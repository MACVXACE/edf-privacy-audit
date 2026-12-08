"""Parse the 256-byte main header of real PhysioNet EDF files (fetched via HTTP Range)
and check whether the `startdate` field (dd.mm.yy) parses under the EDF/EDF+ rule:
yy 85-99 -> 1985-1999, yy 00-84 -> 2000-2084. Stdlib only.

Usage: python -I audit/real_headers.py <dir-with-.hdr256-files> <out.json>
"""
import datetime
import json
import re
import sys
from pathlib import Path

SOURCES = {
    "sleep-edfx_SC4001E0-PSG": "https://physionet.org/files/sleep-edfx/1.0.0/sleep-cassette/SC4001E0-PSG.edf",
    "chbmit_chb01_01": "https://physionet.org/files/chbmit/1.0.0/chb01/chb01_01.edf",
    "eegmmidb_S001R01": "https://physionet.org/files/eegmmidb/1.0.0/S001/S001R01.edf",
}
MONTHS = "JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC".split()


def check(path: Path) -> dict:
    b = path.read_bytes()
    f = lambda a, n: b[a:a + n].decode("latin-1")
    out = {
        "file": path.name,
        "source_url": SOURCES.get(path.stem),
        "bytes_read": len(b),
        "version": f(0, 8),
        "local_patient_id": f(8, 80).rstrip(),
        "local_recording_id": f(88, 80).rstrip(),
        "startdate_raw": f(168, 8),
        "starttime_raw": f(176, 8),
        "header_bytes": f(184, 8).strip(),
        "reserved": f(192, 44).rstrip(),
        "n_records": f(236, 8).strip(),
        "record_duration": f(244, 8).strip(),
        "n_signals": f(252, 4).strip(),
    }
    sd = out["startdate_raw"]
    m = re.fullmatch(r"(\d\d)\.(\d\d)\.(\d\d)", sd)
    out["startdate_format_ok"] = bool(m)
    if m:
        d, mo, yy = map(int, m.groups())
        year = 1900 + yy if yy >= 85 else 2000 + yy
        out["yy"] = yy
        out["year_per_edf_rule"] = year
        try:
            out["startdate_parsed"] = datetime.date(year, mo, d).isoformat()
            out["startdate_valid_calendar_date"] = True
        except ValueError as e:
            out["startdate_valid_calendar_date"] = False
            out["startdate_error"] = str(e)
    out["is_edfplus"] = out["reserved"].startswith(("EDF+C", "EDF+D"))
    rec = out["local_recording_id"].split(" ")
    if rec and rec[0] == "Startdate" and len(rec) > 1:
        out["recording_Startdate_subfield"] = rec[1]
        m2 = re.fullmatch(r"(\d\d)-([A-Z]{3})-(\d{4})", rec[1])
        if m2 and m and m2.group(2) in MONTHS:
            out["recording_Startdate_year"] = int(m2.group(3))
            out["Startdate_year_matches_startdate_yy"] = int(m2.group(3)) == out["year_per_edf_rule"]
    return out


def main():
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    res = [check(p) for p in sorted(src.glob("*.hdr256"))]
    dst.write_text(json.dumps(res, indent=2))
    for r in res:
        print(json.dumps({k: r.get(k) for k in (
            "file", "version", "startdate_raw", "starttime_raw", "reserved", "yy",
            "year_per_edf_rule", "startdate_valid_calendar_date", "is_edfplus",
            "recording_Startdate_subfield", "Startdate_year_matches_startdate_yy")}))


if __name__ == "__main__":
    main()
