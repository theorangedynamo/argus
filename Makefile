.PHONY: test debug debug-demo static-demo

test:
	python3 -m unittest discover -s tests -v

debug:
	python3 tools/debug_harness.py

debug-demo:
	python3 tools/debug_harness.py --demo

static-demo:
	python3 tools/build_static_demo.py --out demo-static
