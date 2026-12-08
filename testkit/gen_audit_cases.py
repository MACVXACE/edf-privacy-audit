"""Independent generator for the EDF privacy-leak audit.

PURE PYTHON STDLIB ONLY: no edfio / mne / pyedflib / numpy.

Writes 6 small EDF+C / EDF+D / BDF+C files into <outdir> plus manifest.json.
Every planted canary is "ZQ" + 10 chars (base32 of sha256(case:field)), so values are
deterministic and reproducible.

Canary placement groups:
  a = main header (local patient / local recording identification subfields)
  b = signal headers (transducer, prefiltering, per-signal reserved)
  c = TAL annotation free text, next to real clinical tags
  d = extra annotations inside Record 0's timekeeping TAL ("+0\\x14\\x14<here>\\x14")
Every file also carries the clinical tags "Sleep stage W", "Seizure", "Photic 10Hz".

Usage: python -I testkit/gen_audit_cases.py <outdir>
"""
import base64
import hashlib
import json
import math
import struct
import sys
from pathlib import Path

N_RECORDS = 10
RECORD_DURATION = 1  # seconds
FS = 64  # samples per record per EEG signal
ANN_SAMPLES = 64  # samples per record of the annotation signal
CLINICAL_TAGS = ["Sleep stage W", "Seizure", "Photic 10Hz"]


def canary(case: str, field: str) -> str:
    h = hashlib.sha256(f"{case}:{field}".encode()).digest()
    return "ZQ" + base64.b32encode(h).decode()[:10]


def fld(value, width: int) -> bytes:
    b = str(value).encode("ascii") if not isinstance(value, bytes) else value
    if len(b) > width:
        raise ValueError(f"field overflow ({len(b)}>{width}): {b!r}")
    return b.ljust(width, b" ")


def tal(onset: float, texts, duration=None) -> bytes:
    """One Time-stamped Annotations List: +onset[\\x15dur]\\x14text\\x14...\\x00"""
    on = f"{onset:+g}"
    if on[0] not in "+-":
        on = "+" + on
    s = on.encode()
    if duration is not None:
        s += b"\x15" + f"{duration:g}".encode()
    s += b"\x14"
    for t in texts:
        s += t.encode("utf-8") + b"\x14"
    return s + b"\x00"


def build(case_id, fmt, plus_type, patient, recording, sig_extra, rec0_extra, anns, record_onsets):
    """fmt: 'EDF'|'BDF'; plus_type: 'C'|'D'.
    sig_extra: dict signal_index -> {transducer, prefilter, reserved}
    rec0_extra: list of extra annotation texts inside record 0's timekeeping TAL
    anns: list of (onset, duration, [texts])
    record_onsets: start time (s) of each data record
    """
    bdf = fmt == "BDF"
    bps = 3 if bdf else 2
    dmin, dmax = (-8388608, 8388607) if bdf else (-32768, 32767)
    signals = [
        dict(label="EEG Fpz-Cz", transducer="AgAgCl electrode", dim="uV", pmin=-500, pmax=500,
             dmin=dmin, dmax=dmax, prefilter="HP:0.1Hz LP:75Hz", ns=FS, reserved="", freq=10.0),
        dict(label="EEG Pz-Oz", transducer="AgAgCl electrode", dim="uV", pmin=-500, pmax=500,
             dmin=dmin, dmax=dmax, prefilter="HP:0.1Hz LP:75Hz", ns=FS, reserved="", freq=6.0),
        dict(label=f"{fmt} Annotations", transducer="", dim="", pmin=-1, pmax=1,
             dmin=dmin, dmax=dmax, prefilter="", ns=ANN_SAMPLES, reserved="", freq=None),
    ]
    for i, extra in sig_extra.items():
        for k, v in extra.items():
            signals[i][k] = (signals[i][k] + " " + v).strip() if k != "reserved" else v
    ns = len(signals)

    hdr = b""
    hdr += b"\xffBIOSEMI" if bdf else fld("0", 8)
    hdr += fld(patient, 80)
    hdr += fld(recording, 80)
    hdr += fld("02.03.02", 8)  # startdate dd.mm.yy  (matches Startdate 02-MAR-2002)
    hdr += fld("14.30.00", 8)  # starttime
    hdr += fld(256 * (ns + 1), 8)
    hdr += fld(f"{fmt}+{plus_type}", 44)
    hdr += fld(N_RECORDS, 8)
    hdr += fld(RECORD_DURATION, 8)
    hdr += fld(ns, 4)
    assert len(hdr) == 256
    for key, w in [("label", 16), ("transducer", 80), ("dim", 8), ("pmin", 8), ("pmax", 8),
                   ("dmin", 8), ("dmax", 8), ("prefilter", 80), ("ns", 8), ("reserved", 32)]:
        for s in signals:
            hdr += fld(s[key], w)
    assert len(hdr) == 256 * (ns + 1)

    # Assign each annotation TAL to the data record whose time span contains its onset.
    per_rec = {r: [] for r in range(N_RECORDS)}
    for onset, dur, texts in anns:
        r = max(i for i, t0 in enumerate(record_onsets) if t0 <= onset)
        assert onset < record_onsets[r] + RECORD_DURATION, "onset falls in a gap"
        per_rec[r].append(tal(onset, texts, dur))

    ann_bytes = ANN_SAMPLES * bps
    data = b""
    for r, t0 in enumerate(record_onsets):
        for s in signals:
            if s["freq"] is None:  # annotation signal
                # timekeeping TAL first; its first annotation is empty: +t0\x14\x14[extras\x14]\x00
                tk = tal(t0, [""] + (rec0_extra if r == 0 else []))
                block = tk + b"".join(per_rec[r])
                assert len(block) <= ann_bytes, f"TAL overflow in record {r}: {len(block)}"
                data += block.ljust(ann_bytes, b"\x00")
            else:
                amp = 0.4 * (s["dmax"] - s["dmin"]) / 2
                for k in range(s["ns"]):
                    t = t0 + k / s["ns"]
                    v = int(round(amp * math.sin(2 * math.pi * s["freq"] * t)))
                    if bdf:
                        data += struct.pack("<i", v)[:3]
                    else:
                        data += struct.pack("<h", v)
    return hdr + data, signals


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"generator": "testkit/gen_audit_cases.py (stdlib only)", "clinical_tags": CLINICAL_TAGS,
                "cases": []}
    cont = [float(i * RECORD_DURATION) for i in range(N_RECORDS)]
    gapped = [0.0, 1.0, 2.0, 3.0, 4.0, 10.0, 11.0, 12.0, 13.0, 14.0]  # EDF+D: 5 s gap

    def clinical(onsets=(1, 3.5, 6)):
        # durations chosen so every annotation ends inside the recorded data
        return [(onsets[0], 5, ["Sleep stage W"]), (onsets[1], 2, ["Seizure"]),
                (onsets[2], 3, ["Photic 10Hz"])]

    clean_pat, clean_rec = "X X X X", "Startdate 02-MAR-2002 X X X"

    def mk(case_id, fname, fmt, plus, groups, record_onsets, clin_onsets):
        cans = []

        def c(group, field):
            v = canary(case_id, field)
            cans.append(dict(group=group, field=field, value=v))
            return v

        patient, recording = clean_pat, clean_rec
        sig_extra, rec0_extra = {}, []
        anns = clinical(clin_onsets)
        if "a" in groups:
            patient = f"{c('a', 'patient.code')} F 02-MAY-1951 {c('a', 'patient.name')} {c('a', 'patient.additional')}"
            recording = (f"Startdate 02-MAR-2002 {c('a', 'recording.admincode')} "
                         f"{c('a', 'recording.technician')} Telemetry03 {c('a', 'recording.additional')}")
        if "b" in groups:
            sig_extra = {
                0: {"transducer": c("b", "sig0.transducer"), "reserved": c("b", "sig0.reserved")},
                1: {"prefilter": c("b", "sig1.prefiltering"), "reserved": c("b", "sig1.reserved")},
                2: {"reserved": c("b", "annsig.reserved")},
            }
        if "c" in groups:
            # (1) standalone free-text annotation; (2) free text in the same TAL as "Seizure"
            anns.append((2, None, [f"Tech note: patient {c('c', 'tal.freetext')} reports headache"]))
            anns = [(o, d, t + [f"Witness {c('c', 'tal.with_seizure')} at bedside"] if t == ["Seizure"] else t)
                    for o, d, t in anns]
        if "d" in groups:
            rec0_extra = [f"Start {c('d', 'rec0_tk.extra1')}", c("d", "rec0_tk.extra2")]

        raw, signals = build(case_id, fmt, plus, patient, recording, sig_extra, rec0_extra, anns, record_onsets)
        assert len(raw) < 5 * 1024 * 1024
        p = out / fname
        p.write_bytes(raw)
        manifest["cases"].append(dict(
            case=case_id, file=fname, format=f"{fmt}+{plus}", groups=sorted(groups), size_bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(), record_onsets=record_onsets, canaries=cans,
            annotations=[dict(onset=o, duration=d, texts=t) for o, d, t in anns],
            rec0_timekeeping_extra=rec0_extra))

    mk("c1", "c1_edfC_header.edf", "EDF", "C", {"a"}, cont, (1, 3.5, 6))
    mk("c2", "c2_edfC_signalhdr.edf", "EDF", "C", {"b"}, cont, (1, 3.5, 6))
    mk("c3", "c3_edfC_tal.edf", "EDF", "C", {"c"}, cont, (1, 3.5, 6))
    mk("c4", "c4_edfD_tal_gap.edf", "EDF", "D", {"c"}, gapped, (1, 3.5, 11))
    mk("c5", "c5_edfC_rec0tk.edf", "EDF", "C", {"d"}, cont, (1, 3.5, 6))
    mk("c6", "c6_bdfC_all.bdf", "BDF", "C", {"a", "b", "c", "d"}, cont, (1, 3.5, 6))

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    for c in manifest["cases"]:
        print(f"{c['file']:24s} {c['format']:6s} {c['size_bytes']:6d} B  canaries={len(c['canaries'])} groups={c['groups']}")


if __name__ == "__main__":
    main()
