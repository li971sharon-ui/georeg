"""The Linux package's set-up (georeg.deploy.linux): Quadlet units, the secrets, the
install checks run first, and the questions."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from georeg import cli, install_check, textfile
from georeg.deploy import linux
from georeg.deploy.linux import Layout, Options
from georeg.jobs import postgres, remote, storage

#: The Linux package's own set-up: Unix permissions and owners.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux hosts only")

REGISTRY = "registry.site.example:5000/georeg"


@pytest.fixture
def given(tmp_path: Path) -> Path:
    """The files an administrator brings: secrets, the AD settings and the CAs."""
    folder = tmp_path / "given"
    folder.mkdir()
    (folder / "db.txt").write_text("﻿s3cret pass\r\n", encoding="utf-8")
    (folder / "token.txt").write_text("tok-0123456789abcdef\n", encoding="utf-8")
    pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    (folder / "ca.pem").write_bytes(pem)
    (folder / "ad-ca.pem").write_bytes(pem)
    (folder / "ad.json").write_text(json.dumps({
        "url": "ldaps://dc.site.example", "domain": "SITE", "base_dn": "DC=site",
        "users_group": "georeg-users", "admins_group": "georeg-admins",
        "ca_file": "ad-ca.pem"}), encoding="utf-8")  # fmt: skip
    return folder


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    return Layout(etc=tmp_path / "etc", units=tmp_path / "units", cache=tmp_path / "cache")


def coordinator(given: Path, **kw: object) -> Options:
    base: dict[str, object] = {
        "role": "coordinator", "image_registry": REGISTRY, "version": "1.0.0",
        "dsn": "georeg@pg.site.example:5000/georeg", "password_source": given / "db.txt",
        "ad_config": given / "ad.json", "proxies": ("10.0.0.5",),
        "public_hosts": ("georeg.site.example",), "roots": (("inputs", "/srv/inputs"),),
    }  # fmt: skip
    return Options(**{**base, **kw})  # type: ignore[arg-type]


def worker(given: Path, **kw: object) -> Options:
    base: dict[str, object] = {
        "role": "worker", "image_registry": REGISTRY, "version": "1.0.0",
        "coordinators": ("https://georeg.site.example",), "token_source": given / "token.txt",
        "ca_source": given / "ca.pem", "roots": (("inputs", "/srv/inputs"),), "name": "gpu-7",
    }  # fmt: skip
    return Options(**{**base, **kw})  # type: ignore[arg-type]


class Recorder:
    """Commands the set-up runs, each answering ``code`` (``fail`` for the checks)."""

    def __init__(self, fail: bool = False) -> None:
        self.argv: list[list[str]] = []
        self.fail = fail

    def __call__(self, argv: Sequence[str]) -> int:
        self.argv.append(list(argv))
        return 2 if self.fail and "check" in argv else 0


def test_the_rules_are_the_services_own() -> None:
    assert linux.ROOT_NAME.pattern == storage.ROOT_NAME.pattern
    for dsn in ("georeg@pg:5432/georeg", "u@[::1]:5432/db", "bad", "u@h/db", "u@h:x/db"):
        try:
            want = postgres.parse_dsn(dsn)
        except ValueError:
            with pytest.raises(ValueError, match="user@host:port"):
                linux.parse_dsn(dsn)
        else:
            assert linux.parse_dsn(dsn) == want
    for url in ("https://g.example", "https://g.example:8443/", "http://g.example",
                "https://u@g.example", "https://g.example/x", "ftp://g"):  # fmt: skip
        ok = url.startswith("https://") and "@" not in url and "/x" not in url
        if ok:
            remote.coordinator_target(url)
            assert linux.coordinator_url(url) == url
        else:
            with pytest.raises(ValueError, match="https://host"):
                linux.coordinator_url(url)


@pytest.mark.parametrize(
    "raw",
    [b"pw\r\nmore", "\ufeffpw\n".encode(), "pw\n".encode("utf-16"), b"", b"\n", b"  pw  "],
)
def test_a_secret_files_first_line_is_read_as_the_services_read_it(
    tmp_path: Path, raw: bytes
) -> None:
    path = tmp_path / "secret.txt"
    path.write_bytes(raw)
    assert linux.first_line(path) == textfile.first_line(path)


def test_the_script_needs_nothing_but_the_standard_library() -> None:
    """The bundle runs it with the host's python3: it imports nothing of georeg's."""
    code = ("import sys, runpy; sys.modules['georeg'] = None; "
            f"runpy.run_path({str(Path(linux.__file__))!r}, run_name='x')")  # fmt: skip
    subprocess.run([sys.executable, "-I", "-c", code], check=True)  # noqa: S603


@pytest.mark.parametrize(
    ("kw", "match"),
    [
        ({"role": "admin"}, "coordinator, worker or both"),
        ({"version": "1.0 beta"}, "image tag"),
        ({"image_registry": "reg istry"}, "registry"),
        ({"roots": (("Inputs", "/srv/in"),)}, "lower-case name"),
        ({"roots": (("in", "relative"),)}, "absolute"),
        ({"roots": (("in", "/a"), ("in", "/b"))}, "given twice"),
        ({"roots": (("in", "/has space"),)}, "spaces"),
        ({"coordinators": (), "dsn": ""}, "one of them"),
        ({"coordinators": ("http://g.example",)}, "https://host"),
        ({"token_source": None}, "--token-file"),
        ({"roots": ()}, "--cache-gb"),
        ({"cache_gb": 4.0}, "--cache-gb"),
        ({"proxies": ("10.0.0.5",)}, "for a coordinator"),
        ({"gpu": "tpu"}, "auto, gpu or cpu"),
        ({"name": "has space"}, "spaces"),
        ({"set_admin_password": True}, "for a coordinator"),
        ({"coordinators": (), "dsn": "g@pg:5432/g"}, "--password-file"),
    ],
)
def test_a_workers_answers_are_checked(given: Path, kw: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        worker(given, **kw)


@pytest.mark.parametrize(
    ("kw", "match"),
    [
        ({"dsn": ""}, "needs --dsn"),
        ({"proxies": ()}, "--trusted-proxy"),
        ({"proxies": ("nginx",)}, "address or a network"),
        ({"public_hosts": ("a b",)}, "host name"),
        ({"coordinators": ("https://g.example",)}, "for a worker"),
        ({"cache_gb": 4.0}, "sees no share"),
        ({"port": 0}, "between 1024 and 65535"),
        ({"port": 443}, "between 1024 and 65535"),  # rootless: no privileged port
        ({"port": 50051}, "must differ"),
    ],
)
def test_a_coordinators_answers_are_checked(given: Path, kw: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        coordinator(given, **kw)


def test_a_worker_through_nginx(given: Path, layout: Layout) -> None:
    run = Recorder()
    out: list[str] = []
    [unit] = linux.setup(worker(given), layout, run=run, gpus=1,
                         specs=[given / "ca.pem"], out=out.append)  # fmt: skip
    assert unit == layout.units / "georeg-worker.container"
    text = unit.read_text()
    assert f"Image={REGISTRY}/georeg-worker:1.0.0" in text
    assert f"Volume={layout.secrets}:/run/georeg/secrets:ro,Z" in text
    assert "Volume=/srv/inputs:/mnt/georeg/inputs" in text
    assert "AddDevice=nvidia.com/gpu=all" in text
    assert ("Exec=--name gpu-7 --coordinator https://georeg.site.example --token-file "
            "/run/georeg/secrets/worker-token --ca-file /run/georeg/secrets/ca.pem "
            "--root inputs=/mnt/georeg/inputs") in text  # fmt: skip
    assert "Network=host" in text
    assert "Restart=always" in text
    # the checks ran first, in the worker's image, with the same arguments and devices
    check, linger, reload, restart = run.argv
    exec_args = text.split("Exec=")[1].splitlines()[0].split()
    assert check[:2] == ["podman", "run"]
    assert check[-len(exec_args) - 5 :] == [
        "--entrypoint", "georeg", f"{REGISTRY}/georeg-worker:1.0.0", "check", "worker",
        *exec_args]  # fmt: skip
    assert check[check.index("--device") + 1] == "nvidia.com/gpu=all"
    assert f"{layout.secrets}:/run/georeg/secrets:ro,Z" not in check  # the staged ones
    assert "--userns" in check
    assert check[check.index("--userns") + 1] == "keep-id:uid=1001,gid=0"
    assert "UserNS=keep-id:uid=1001,gid=0" in text  # the containers' user is the account
    assert "WantedBy=default.target" in text
    assert linger == ["loginctl", "enable-linger"]  # started at boot, logged in or not
    assert reload == ["systemctl", "--user", "daemon-reload"]
    assert restart == ["systemctl", "--user", "restart", "georeg-worker.service"]
    # the secrets: copied, as the services read them, and only they
    assert sorted(p.name for p in layout.secrets.iterdir()) == ["ca.pem", "worker-token"]
    assert (layout.secrets / "worker-token").read_text() == "tok-0123456789abcdef\n"
    # the account's alone
    assert oct(layout.secrets.stat().st_mode & 0o777) == "0o700"
    assert oct((layout.secrets / "ca.pem").stat().st_mode & 0o777) == "0o600"
    assert "checks passed" in layout.check_report.read_text()
    assert not list(layout.etc.glob(".secrets-*"))


def test_a_failed_check_changes_nothing(given: Path, layout: Layout) -> None:
    run = Recorder()
    linux.setup(worker(given), layout, run=run, gpus=0)
    before = layout.units.joinpath("georeg-worker.container").read_text()
    token = (layout.secrets / "worker-token").read_text()
    (given / "token.txt").write_text("another-token-0123456789\n")
    run = Recorder(fail=True)
    with pytest.raises(ValueError, match="install checks failed for georeg-worker"):
        linux.setup(worker(given, version="2.0.0"), layout, run=run, gpus=0)
    assert [a[:2] for a in run.argv] == [["podman", "run"]]  # nothing restarted
    assert layout.units.joinpath("georeg-worker.container").read_text() == before
    assert (layout.secrets / "worker-token").read_text() == token
    assert not list(layout.etc.glob(".secrets-*"))
    # --checks warn installs anyway, and says so
    linux.setup(worker(given, version="2.0.0"), layout, checks="warn", run=run, gpus=0)
    assert "georeg-worker:2.0.0" in layout.units.joinpath("georeg-worker.container").read_text()
    assert "failed checks" in layout.check_report.read_text()


def test_an_upgrade_keeps_the_secrets_it_is_not_given(given: Path, layout: Layout) -> None:
    linux.setup(coordinator(given), layout, run=Recorder())
    key = (layout.secrets / "connections.key").read_text()
    assert len(bytes.fromhex(key.strip())) == 32
    # an upgrade gives the database password again (it names the database), not the key
    linux.setup(coordinator(given, version="1.1.0", ad_config=None), layout, run=Recorder())
    assert (layout.secrets / "connections.key").read_text() == key
    text = (layout.units / "georeg-coordinator.container").read_text()
    assert "--ad-config /run/georeg/secrets/ad.json" in text  # kept from before


def test_a_coordinator(given: Path, layout: Layout) -> None:
    run = Recorder()
    [unit] = linux.setup(coordinator(given), layout, run=run, gpus=2)
    text = unit.read_text()
    assert f"Image={REGISTRY}/georeg-coordinator:1.0.0" in text
    assert "AddDevice" not in text  # a coordinator alone runs no tasks
    exec_line = text.split("Exec=")[1].splitlines()[0]
    for part in ("--host 0.0.0.0 --port 8000 --worker-port 50051",
                 "--dsn georeg@pg.site.example:5000/georeg",
                 "--password-file /run/georeg/secrets/db-password",
                 "--secret-key-file /run/georeg/secrets/connections.key",
                 "--ad-config /run/georeg/secrets/ad.json", "--trusted-proxy 10.0.0.5",
                 "--public-host georeg.site.example",
                 "--root inputs=/mnt/georeg/inputs"):  # fmt: skip
        assert part in exec_line
    assert "--workers" not in exec_line
    assert run.argv[0][-len(exec_line.split()) - 2 :][:2] == ["check", "serve"]
    # the AD settings, with their CA as the container sees it
    ad = json.loads((layout.secrets / "ad.json").read_text())
    assert ad["ca_file"] == "/run/georeg/secrets/ad-ca.pem"
    assert (layout.secrets / "ad-ca.pem").read_bytes().startswith(b"-----BEGIN CERT")
    assert (layout.secrets / "db-password").read_text() == "s3cret pass\n"


def test_both_runs_the_workers_in_the_coordinator(given: Path, layout: Layout) -> None:
    run = Recorder()
    [unit] = linux.setup(coordinator(given, role="both"), layout, run=run, gpus=1,
                         specs=[given / "ca.pem"])  # fmt: skip
    text = unit.read_text()
    assert "--workers auto" in text
    assert "AddDevice=nvidia.com/gpu=all" in text
    linux.setup(coordinator(given, role="both", gpu="cpu"), layout, run=run, gpus=1)
    text = unit.read_text()
    assert "--workers cpu" in text
    assert "AddDevice" not in text


def test_a_role_given_up_is_stopped(given: Path, layout: Layout) -> None:
    linux.setup(worker(given), layout, run=Recorder(), gpus=0)
    run = Recorder()
    linux.setup(coordinator(given), layout, run=run)
    assert ["systemctl", "--user", "stop", "georeg-worker.service"] in run.argv
    assert sorted(p.name for p in layout.units.iterdir()) == ["georeg-coordinator.container"]


def test_a_worker_against_the_database_with_no_share(given: Path, layout: Layout) -> None:
    with pytest.raises(ValueError, match="--cache-gb"):
        worker(given, coordinators=(), dsn="g@pg:5432/g", password_source=given / "db.txt",
               roots=(), cache_gb=4.0)  # fmt: skip
    options = worker(given, coordinators=("https://g.example",), roots=(), cache_gb=4.0,
                     ca_source=None, gpu="cpu")  # fmt: skip
    [unit] = linux.setup(options, layout, run=Recorder(), gpus=1)
    text = unit.read_text()
    assert f"Volume={layout.cache}:/var/lib/georeg/cache:Z" in text
    assert "--cache /var/lib/georeg/cache --cache-gb 4.0 --resource cpu" in text
    assert "--ca-file" not in text
    assert "AddDevice" not in text
    assert layout.cache.is_dir()
    db = worker(given, coordinators=(), token_source=None, ca_source=None,
                dsn="georeg@pg:5432/georeg", password_source=given / "db.txt")  # fmt: skip
    [unit] = linux.setup(db, layout, run=Recorder(), gpus=0)
    assert ("--dsn georeg@pg:5432/georeg --password-file /run/georeg/secrets/db-password"
            in unit.read_text())  # fmt: skip


def test_the_gpu(given: Path, tmp_path: Path) -> None:
    spec = tmp_path / "nvidia.yaml"
    assert not linux.use_gpu(worker(given), 0, [spec])
    with pytest.raises(ValueError, match="no NVIDIA GPU"):
        linux.use_gpu(worker(given, gpu="gpu"), 0, [spec])
    with pytest.raises(ValueError, match="nvidia-ctk cdi generate"):
        linux.use_gpu(worker(given), 2, [spec])
    assert not linux.use_gpu(worker(given, gpu="cpu"), 2, [spec])
    spec.touch()
    assert linux.use_gpu(worker(given), 2, [spec])
    assert not linux.use_gpu(coordinator(given), 2, [spec])
    devices = tmp_path / "pci"
    for name, vendor, cls in (("0000-01-00.0", "0x10de", "0x030000"),
                              ("0000-02-00.0", "0x10de", "0x040300"),
                              ("0000-03-00.0", "0x8086", "0x030000")):  # fmt: skip
        (devices / name).mkdir(parents=True)
        (devices / name / "vendor").write_text(vendor + "\n")
        (devices / name / "class").write_text(cls + "\n")
    (devices / "0000-04-00.0").mkdir()
    (devices / "0000-04-00.0" / "vendor").write_text("0x10de\n")
    (devices / "0000-04-00.0" / "class").write_text("0x030200\n")  # a 3D controller
    (devices / "0000-05-00.0").mkdir()  # unreadable: no files
    assert linux.pci_nvidia_gpus(devices) == 2
    assert install_check.pci_nvidia_gpus(devices) == 2
    assert linux.pci_nvidia_gpus(tmp_path / "none") == 0


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda g: (g / "token.txt").write_text("\n"), "no worker token"),
        (lambda g: (g / "ca.pem").write_text("not pem"), "no PEM certificate"),
    ],
)
def test_unusable_worker_secrets(given: Path, layout: Layout, change, match: str) -> None:  # type: ignore[no-untyped-def]
    change(given)
    with pytest.raises(ValueError, match=match):
        linux.setup(worker(given), layout, run=Recorder(), gpus=0)
    assert not layout.secrets.exists()
    assert not list(layout.etc.glob(".secrets-*"))


@pytest.mark.parametrize(
    ("ad", "match"),
    [
        ("not json", "not the AD settings"),
        (json.dumps({"url": "ldap://dc"}), "ldaps://"),
        (json.dumps({"url": "ldaps://dc", "ca_file": "missing.pem"}), "missing.pem"),
    ],
)
def test_unusable_ad_settings(given: Path, layout: Layout, ad: str, match: str) -> None:
    (given / "ad.json").write_text(ad)
    with pytest.raises((ValueError, OSError), match=match):
        linux.setup(coordinator(given), layout, run=Recorder())


def test_a_coordinator_needs_sign_in(given: Path, layout: Layout) -> None:
    with pytest.raises(ValueError, match="needs sign-in"):
        linux.setup(coordinator(given, ad_config=None), layout, run=Recorder())
    assert coordinator(given, name="geo_coord01").role  # a coordinator uses no name

    def admin_password(argv: Sequence[str]) -> int:
        """georeg admin-password, writing the hash where the staging folder is mounted."""
        if "admin-password" in argv:
            volume = argv[argv.index("--volume") + 1]
            tmp = Path(volume.split(":")[0], "admin.hash.tmp")  # as atomic_write does
            tmp.write_text("hash\n")
            tmp.replace(tmp.with_name("admin.hash"))
        return 0

    options = coordinator(given, ad_config=None, set_admin_password=True)
    [unit] = linux.setup(options, layout, run=admin_password)
    assert "--ad-config" not in unit.read_text()
    assert (layout.secrets / "admin.hash").read_text() == "hash\n"
    # an upgrade keeps it, and a failed reset changes nothing
    linux.setup(coordinator(given, ad_config=None), layout, run=Recorder())
    with pytest.raises(RuntimeError, match="admin-password failed"):
        linux.setup(options, layout, run=lambda argv: 1)
    assert (layout.secrets / "admin.hash").read_text() == "hash\n"
    run = Recorder(fail=True)  # set before the checks, and thrown away when they fail
    with pytest.raises(ValueError, match="install checks failed"):
        linux.setup(options, layout, run=lambda argv: admin_password(argv) or run(argv))
    assert not list(layout.etc.glob(".secrets-*"))


def test_a_run_stopped_midway_is_recovered(given: Path, layout: Layout) -> None:
    linux.setup(coordinator(given), layout, run=Recorder())
    key = (layout.secrets / "connections.key").read_text()
    # stopped between the two renames: the secrets are in .secrets-old alone
    layout.secrets.rename(layout.etc / ".secrets-old")
    stale = layout.etc / ".secrets-abc123"  # and a staging folder left behind
    stale.mkdir(mode=0o500)
    linux.setup(coordinator(given), layout, run=Recorder())
    assert (layout.secrets / "connections.key").read_text() == key
    assert not list(layout.etc.glob(".secrets-*"))


def test_a_cache_exists_before_its_check(given: Path, layout: Layout) -> None:
    seen: list[bool] = []

    def run(argv: Sequence[str]) -> int:
        if "check" in argv:
            seen.append(layout.cache.is_dir())
        return 0

    linux.setup(worker(given, roots=(), cache_gb=4.0), layout, run=run, gpus=0)
    assert seen == [True]


def test_a_failed_restart_is_reported(given: Path, layout: Layout) -> None:
    with pytest.raises(RuntimeError, match="daemon-reload failed"):
        linux.setup(worker(given), layout, run=lambda argv: 1 if "systemctl" in argv else 0,
                    gpus=0)  # fmt: skip
    with pytest.raises(ValueError, match="stop or warn"):
        linux.setup(worker(given), layout, checks="maybe", run=Recorder(), gpus=0)


def test_exec_escapes_what_systemd_expands() -> None:
    service = linux.Service("georeg-worker", "img", ("--name", "50%$x"), (), ())
    assert "Exec=--name 50%%$$x" in service.unit()


def answers(*replies: str):  # type: ignore[no-untyped-def]
    it = iter(replies)
    prompts: list[str] = []

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        return next(it)

    ask.prompts = prompts  # type: ignore[attr-defined]
    return ask


def test_the_questions_for_a_worker(given: Path) -> None:
    have = linux.parser().parse_args([])
    ask = answers("", REGISTRY, "1.0.0", "nginx", "https://g.example",
                  "https://g2.example", str(given / "token.txt"), str(given / "ca.pem"),
                  "inputs=/srv/inputs", "maybe", "cpu")  # fmt: skip
    a = linux.interview(ask, have)
    options = linux.options_from(a)
    assert options.role == "worker"  # the default
    assert options.coordinators == ("https://g.example", "https://g2.example")
    assert options.roots == (("inputs", "/srv/inputs"),)
    assert options.gpu == "cpu"
    assert options.ca_source == given / "ca.pem"


@pytest.fixture
def in_use(monkeypatch: pytest.MonkeyPatch) -> set[int]:
    """The ports other programs use (none of this machine's own is looked at)."""
    used: set[int] = set()
    monkeypatch.setattr(linux, "port_is_free", lambda port: port not in used)
    return used


def test_the_questions_for_a_coordinator(given: Path, in_use: set[int]) -> None:
    ask = answers("both", REGISTRY, "1.0.0", "georeg@pg:5432/georeg",
                  str(given / "db.txt"), "", "", "10.0.0.5 10.0.0.6", "georeg.example", "",
                  "", "")  # fmt: skip
    a = linux.interview(ask, linux.parser().parse_args([]))
    assert a.set_admin_password
    assert a.ad_config is None
    # run again on a coordinator that has sign-in: not asked again
    again = answers("both", REGISTRY, "1.1.0", "georeg@pg:5432/georeg",
                    str(given / "db.txt"), "", "", "10.0.0.5", "", "", "")  # fmt: skip
    b = linux.interview(again, linux.parser().parse_args([]), kept=["admin.hash"])
    assert not b.set_admin_password
    assert b.ad_config is None
    options = linux.options_from(a)
    assert options.role == "both"
    assert (options.port, options.worker_port) == (8000, 50051)
    assert options.proxies == ("10.0.0.5", "10.0.0.6")
    assert options.gpu == "auto"
    assert options.roots == ()
    # a worker through NGINX with no shares is asked for its cache
    ask = answers("worker", REGISTRY, "1.0.0", "nginx", "https://g.example", "",
                  str(given / "token.txt"), "", "", "auto", "8")  # fmt: skip
    options = linux.options_from(linux.interview(ask, linux.parser().parse_args([])))
    assert options.cache_gb == 8.0
    assert options.ca_source is None


def _ports_asked(in_use: set[int], *replies: str, **kw: object) -> tuple[Options, list[str]]:
    """A coordinator's options with its ports answered, and the prompts about them."""
    argv = ["--role", "coordinator", "--image-registry", REGISTRY, "--version", "1",
            "--dsn", "georeg@pg:5432/georeg", "--password-file", "db.txt", "--trusted-proxy",
            "10.0.0.5", "--public-host", "g.example", "--set-admin-password",
            "--root", "inputs=/srv/inputs"]  # fmt: skip
    ask = answers(*replies)
    a = linux.interview(ask, linux.parser().parse_args(argv), **kw)  # type: ignore[arg-type]
    return linux.options_from(a), ask.prompts  # type: ignore[attr-defined]


def test_free_ports_are_offered(in_use: set[int], capsys: pytest.CaptureFixture[str]) -> None:
    in_use |= {8000, 8002, 50051}
    options, prompts = _ports_asked(in_use, "", "")
    assert (options.port, options.worker_port) == (8001, 50052)
    assert "(free now: 8001, 8003, 8004, 8005, 8006) [8001]" in prompts[0]
    # a taken one, one that is no port, and georeg's other are asked again
    options, prompts = _ports_asked(in_use, "8002", "80", "web", "9000", "9000", "9001")
    assert (options.port, options.worker_port) == (9000, 9001)
    assert len(prompts) == 6
    out = capsys.readouterr().out
    assert "another program uses port 8002" in out
    assert "georeg's other port" in out


def test_its_own_ports_are_kept_though_it_runs(
    given: Path, layout: Layout, in_use: set[int]
) -> None:
    assert linux.kept_ports(layout) == {}
    before = coordinator(given, port=8100, worker_port=50100)
    linux.setup(before, layout, run=Recorder())
    own = linux.kept_ports(layout)
    assert own == {"--port": 8100, "--worker-port": 50100}
    in_use |= {8000, 8100, 50100}  # it runs, and so does another program
    options, _ = _ports_asked(in_use, "", "", ports=own, running=True)
    assert (options.port, options.worker_port) == (8100, 50100)
    asked: list[Sequence[str]] = []
    linux.check_ports(before, layout, lambda argv: asked.append(argv) or 0)
    assert asked[0] == ["systemctl", "--user", "is-active", "--quiet", "georeg-coordinator.service"]
    with pytest.raises(ValueError, match=r"port 8000: give --port a free one \(8001, 8002"):
        linux.check_ports(coordinator(given), layout, Recorder())
    linux.check_ports(worker(given), layout)  # it listens on none
    # its other port is never the default: Enter would be refused each time
    options, prompts = _ports_asked(in_use, "50100", "", ports=own, running=True)
    assert (options.port, options.worker_port) == (50100, 50051)
    assert len(prompts) == 2


def test_its_old_ports_are_not_its_own_once_stopped(
    given: Path, layout: Layout, in_use: set[int]
) -> None:
    before = coordinator(given, port=8100, worker_port=50100)
    linux.setup(before, layout, run=Recorder())
    in_use.add(8100)  # why it stopped: another program took it
    options, _ = _ports_asked(in_use, "", "", ports=linux.kept_ports(layout))
    assert (options.port, options.worker_port) == (8000, 50100)
    with pytest.raises(ValueError, match="uses port 8100"):
        linux.check_ports(before, layout, lambda argv: 3)


@pytest.mark.skipif(sys.platform != "linux", reason="macOS shares such a port")
def test_a_port_another_program_listens_on_is_not_free() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        assert not linux.port_is_free(port)
        assert port not in linux.free_ports(port, count=2)
    assert linux.port_is_free(port)
    assert linux.free_ports(65536) == []


def test_a_taken_port_stops_the_set_up(
    given: Path, layout: Layout, in_use: set[int], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    in_use.add(8000)
    ran: list[Options] = []
    monkeypatch.setattr(linux, "setup", lambda o, layout, checks: ran.append(o) or [])
    monkeypatch.setattr(linux.Layout, "home", classmethod(lambda cls: layout))
    monkeypatch.setattr(linux.os, "geteuid", lambda: 1000, raising=False)
    argv = ["--yes", "--role", "coordinator", "--image-registry", REGISTRY, "--version", "1",
            "--dsn", "georeg@pg:5432/georeg", "--password-file", str(given / "db.txt"),
            "--trusted-proxy", "10.0.0.5"]  # fmt: skip
    assert linux.main(argv) == 2
    assert "another program on this machine uses port 8000" in capsys.readouterr().err
    assert not ran
    assert linux.main([*argv, "--port", "8001"]) == 0
    assert linux.main([*argv, "--checks", "warn"]) == 0
    assert [o.port for o in ran] == [8001, 8000]


def test_main(
    given: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[tuple[Options, str]] = []

    def setup(options: Options, layout: Layout, *, checks: str) -> list[Path]:
        seen.append((options, checks))
        return [Path("/etc/containers/systemd/georeg-worker.container")]

    monkeypatch.setattr(linux, "setup", setup)
    monkeypatch.setattr(linux.Layout, "home", classmethod(lambda cls: Layout(
        given / "etc", given / "units", given / "cache")))  # fmt: skip
    monkeypatch.setattr(linux.os, "geteuid", lambda: 1000)
    argv = ["--yes", "--role", "worker", "--image-registry", REGISTRY, "--version", "1",
            "--coordinator", "https://g.example", "--token-file", str(given / "token.txt"),
            "--root", "inputs=/srv/inputs", "--checks", "warn"]  # fmt: skip
    assert linux.main(argv) == 0
    assert seen[0][1] == "warn"
    assert "wrote /etc/containers" in capsys.readouterr().out
    assert linux.main(["--yes", "--role", "worker", "--root", "bad"]) == 2
    assert "name=/folder" in capsys.readouterr().err
    monkeypatch.setattr(linux.os, "geteuid", lambda: 0)
    assert linux.main(argv) == 2
    assert "not root" in capsys.readouterr().err


def test_the_layout_is_the_accounts_home(tmp_path: Path) -> None:
    layout = Layout.home(tmp_path)
    assert layout.units == tmp_path / ".config/containers/systemd"  # rootless Quadlet's
    assert layout.secrets == tmp_path / ".config/georeg/secrets"
    assert Layout.home().etc == Path.home() / ".config/georeg"


def test_lingering_refused_is_reported(given: Path, layout: Layout) -> None:
    with pytest.raises(RuntimeError, match="enable-linger <this account>"):
        linux.setup(worker(given), layout, gpus=0,
                    run=lambda argv: 1 if argv[0] == "loginctl" else 0)  # fmt: skip


def test_georeg_setup_linux_is_the_same_command(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr(linux, "run_setup", lambda a: seen.append(a.role) or 0)
    assert cli.main(["--log-format", "json", "setup-linux", "--role", "worker"]) == 0
    assert seen == ["worker"]
