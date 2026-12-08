# EDF privacy-leak audit. Recipes use a TAB indent.
# PYTHON: interpreter used to create .venv (CI passes CPython 3.12).
PYTHON    ?= python3
PY        := .venv/bin/python -I
CASES     := testkit/cases
WORK      := build/work
RESULTS   := results
PRERAU    := ext/prerau_git/EDF_deidentify_toolbox
PRERAU_COMMIT := cc422fc4479beb233e9f9042e4d8de10f60def4e
PHYSIONET_C   := ext/physionet_edfanon/edf-anonymize.c
PHYSIONET_SHA := d2b0199ebb19f9a7d77454da09a7f5664bb7ee1e9299f504262c20a471330925

.PHONY: setup audit cases run check verify real-headers clean-work clean

## setup: venv from pinned requirements, fetch pinned third-party sources, compile edf-anonymize
setup: .venv/.installed $(PRERAU)/.git build/edf-anonymize

.venv/.installed: testkit/requirements.txt
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q -r testkit/requirements.txt
	touch $@

$(PRERAU)/.git:
	mkdir -p ext/prerau_git
	git clone -q https://github.com/preraulab/EDF_deidentify_toolbox $(PRERAU)
	git -C $(PRERAU) checkout -q $(PRERAU_COMMIT)

$(PHYSIONET_C):
	mkdir -p ext/physionet_edfanon
	curl -sSfL -o $@ https://physionet.org/files/edf-anonymize/1.0.0/edf-anonymize.c

build/edf-anonymize: $(PHYSIONET_C)
	echo "$(PHYSIONET_SHA)  $(PHYSIONET_C)" | shasum -a 256 -c -
	mkdir -p build
	cc -std=gnu89 -w -O1 -o $@ $(PHYSIONET_C)

## audit: generate -> load gate -> run every anonymizer -> scan -> report -> verify. KEEP=1 keeps build/work.
audit: setup cases run check verify
	@if [ "$(KEEP)" != "1" ]; then rm -rf $(WORK); echo "removed $(WORK) (use KEEP=1 to keep outputs)"; fi

cases:
	$(PY) testkit/gen_audit_cases.py $(CASES)
	$(PY) testkit/verify_cases.py $(CASES) $(RESULTS)/precheck_load.json

run:
	$(PY) audit/run_audit.py $(CASES) $(WORK)

## check: re-scan existing $(WORK) outputs only (does not re-run any anonymizer)
check:
	$(PY) audit/check_leaks.py $(CASES) $(WORK) $(RESULTS)

## verify: re-derive every count in the report/README from the JSON (+ byte re-scan if outputs exist)
verify:
	$(PY) audit/verify_report.py $(RESULTS) README.md

## real-headers: re-fetch first 256 bytes of 3 PhysioNet EDFs and parse startdate
real-headers:
	mkdir -p ext/physionet_headers
	curl -sSfL -r 0-255 -o ext/physionet_headers/sleep-edfx_SC4001E0-PSG.hdr256 https://physionet.org/files/sleep-edfx/1.0.0/sleep-cassette/SC4001E0-PSG.edf
	curl -sSfL -r 0-255 -o ext/physionet_headers/chbmit_chb01_01.hdr256 https://physionet.org/files/chbmit/1.0.0/chb01/chb01_01.edf
	curl -sSfL -r 0-255 -o ext/physionet_headers/eegmmidb_S001R01.hdr256 https://physionet.org/files/eegmmidb/1.0.0/S001/S001R01.edf
	$(PY) audit/real_headers.py ext/physionet_headers $(RESULTS)/real_headers.json

clean-work:
	rm -rf $(WORK)

clean: clean-work
	rm -rf build $(CASES)
