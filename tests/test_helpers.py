import io
import ipaddress
import json
import os

import pytest

import linux_pc_check as lpc


def test_owners_know_the_usr_merge_and_alternatives(tmp_path):
    info = tmp_path / "info"
    info.mkdir()
    (info / "coreutils.list").write_text("/bin/ls\n/usr/bin/cat\n")
    owners = lpc.Owners(str(info))
    assert owners.of("/usr/bin/ls") == "coreutils" and owners.of("/bin/cat") == "coreutils"
    assert owners.of("/usr/local/bin/tool") is None
    link = tmp_path / "editor"
    os.symlink("/etc/alternatives/editor", link)
    assert owners.unowned([str(link), "/usr/local/bin/tool", "/bin/ls"]) == ["/usr/local/bin/tool"]


def test_package_sources_from_apt_lists(tmp_path):
    lists = tmp_path / "deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages"
    lists.write_text("Package: bash\nVersion: 5.2.37-2\n\nPackage: curl\nVersion: 8.14.1-2\n")
    other = tmp_path / "repo.example.com_apt_dists_stable_main_binary-amd64_Packages"
    other.write_text("Package: tool\nVersion: 1.0\n")
    index = lpc.packages_index([str(lists), str(other)])
    assert index[("bash", "5.2.37-2")] == {"deb.debian.org/debian"}
    assert index[("tool", "1.0")] == {"repo.example.com/apt"}
    assert lpc.DEBIAN_ARCHIVE.search("deb.debian.org/debian") and not lpc.DEBIAN_ARCHIVE.search("repo.example.com/apt")


def test_npm_lock_and_osv_fix_versions():
    lock = {"packages": {"": {"name": "app"}, "node_modules/left-pad": {"version": "1.3.0"},
                         "node_modules/a/node_modules/@scope/b": {"version": "2.0.0"}, "node_modules/x": {}}}
    assert lpc.npm_packages(lock) == {("left-pad", "1.3.0"), ("@scope/b", "2.0.0")}
    vuln = {"affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"},
                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]},
                         {"package": {"ecosystem": "npm", "name": "jinja2"}, "ranges": [{"events": [{"fixed": "9"}]}]}]}
    assert lpc.fixed_versions(vuln, "jinja2", "PyPI") == ["2.10.1"]


def test_osv_is_asked_in_batches_of_500():
    calls = []

    def opener(request, timeout=None):
        queries = json.loads(request.data)["queries"]
        calls.append(len(queries))
        results = [{"vulns": [{"id": "MAL-1"}]} if q["package"]["name"] == "evil" else {} for q in queries]
        return io.BytesIO(json.dumps({"results": results}).encode())

    packages = [(f"p{i}", "1.0") for i in range(1100)] + [("evil", "0.1")]
    hits = lpc.osv_query("npm", packages, opener)
    assert calls == [500, 500, 101] and hits == {("evil", "0.1"): ["MAL-1"]}


def test_small_checks(tmp_path):
    anywhere_v4 = f"{ipaddress.IPv4Address(0)}:22"  # how ss shows a port open on every IPv4 interface
    assert lpc.open_to_all(anywhere_v4) and lpc.open_to_all("[::]:445") and lpc.open_to_all("*:5353")
    assert not lpc.open_to_all("localhost:631") and not lpc.open_to_all("[::1]:631")
    assert not lpc.open_to_all("[fe80::1%eth9]:5353")
    assert lpc.SUSPICIOUS_SHELL.search('eval "$(curl -s https://example.com/x)"')
    assert not lpc.SUSPICIOUS_SHELL.search('export PATH="$HOME/.local/bin:$PATH"')
    assert lpc.run(["no-such-program-here"])[2] == -1


def test_extension_names_from_locales(tmp_path):
    ext = tmp_path / "abcdef" / "1.0"
    (ext / "_locales" / "en").mkdir(parents=True)
    (ext / "manifest.json").write_text(json.dumps({"name": "__MSG_appName__", "version": "1.0"}))
    (ext / "_locales" / "en" / "messages.json").write_text(json.dumps({"appname": {"message": "Example Blocker"}}))
    assert lpc.extension_name(ext / "manifest.json") == "Example Blocker"


def test_outputs_must_be_new_and_different(tmp_path):
    existing = tmp_path / "report.txt"
    existing.write_text("old")
    with pytest.raises(SystemExit):
        lpc.main([str(existing), str(tmp_path / "details.json")])
    with pytest.raises(SystemExit):
        lpc.main([str(tmp_path / "same.txt"), str(tmp_path / "same.txt")])
    assert existing.read_text() == "old"


def test_versions_come_from_metadata_without_running_anything(tmp_path):
    site = tmp_path / "lib" / "python3.12" / "site-packages"
    (site / "Requests-2.31.0.dist-info").mkdir(parents=True)
    (site / "Requests-2.31.0.dist-info" / "METADATA").write_text("Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
    (site / "broken.dist-info").mkdir()
    assert lpc.dist_infos(site) == [("requests", "2.31.0")]


def test_odd_json_does_not_break_anything(tmp_path):
    assert lpc.npm_packages([1, 2]) == set() and lpc.npm_packages({"packages": "x"}) == set()
    manifest = tmp_path / "manifest.json"
    manifest.write_text("[]")
    assert lpc.extension_name(manifest) == "?"


def test_outputs_are_private_and_never_replace_anything(tmp_path):
    out = tmp_path / "report.txt"
    lpc.write_private(out, "x")
    assert out.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        lpc.write_private(out, "y")
    link = tmp_path / "link.txt"
    os.symlink(tmp_path / "elsewhere.txt", link)
    with pytest.raises(OSError):
        lpc.write_private(link, "y")
    assert not (tmp_path / "elsewhere.txt").exists()


def test_osv_follows_pages():
    def opener(request, timeout=None):
        body = json.loads(request.data)
        if "queries" in body:
            return io.BytesIO(json.dumps({"results": [{"vulns": [{"id": "A"}], "next_page_token": "t1"}]}).encode())
        more = {"vulns": [{"id": "B"}], "next_page_token": "t2"} if body["page_token"] == "t1" else {"vulns": [{"id": "C"}]}
        return io.BytesIO(json.dumps(more).encode())

    assert lpc.osv_query("PyPI", [("pkg", "1.0")], opener) == {("pkg", "1.0"): ["A", "B", "C"]}
