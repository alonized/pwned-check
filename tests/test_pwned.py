from pwned_check import check_hash_list, parse_range, sha1, times_pwned, verdict

# sha1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
FAKE = {"5BAA6": "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"}
calls = []


def fetch(prefix):
    calls.append(prefix)
    return parse_range(FAKE.get(prefix, ""))


def test_sha1():
    assert sha1("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_only_prefix_is_sent():
    calls.clear()
    assert times_pwned("password", fetch) == 9659365
    assert calls == ["5BAA6"]


def test_padding_rows_ignored():
    assert parse_range("ABC:0\nDEF:3\nbroken")["DEF"] == 3


def test_not_found():
    assert times_pwned("a-very-unlikely-passphrase-7731", fetch) == 0


def test_hash_list_caches_prefixes():
    calls.clear()
    res = list(check_hash_list(["5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", "5baa6" + "0" * 35, "short"], fetch))
    assert res[0][1] == 9659365 and res[1][1] == 0 and len(res) == 2
    assert calls == ["5BAA6"]


def test_verdict():
    assert "not found" in verdict(0) and "now" in verdict(1000)
