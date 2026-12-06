IMAGE ?= voiceguard:1.0.0
CALLS ?= 100000
SEED ?= 7
OUT ?= $(CURDIR)/out
PY ?= python3

.PHONY: run build test bench audit local local-test clean

run: build
	mkdir -p $(OUT)
	docker run --rm --user $$(id -u):$$(id -g) -v $(OUT):/app/out $(IMAGE) run --calls $(CALLS) --seed $(SEED) --out /app/out --min-precision 0.95 --min-recall 0.90

build:
	docker build -t $(IMAGE) .

test: build
	docker run --rm --entrypoint python $(IMAGE) -m pytest -q

bench: build
	mkdir -p $(OUT)
	docker run --rm --user $$(id -u):$$(id -g) -v $(OUT):/app/out $(IMAGE) bench --calls 20000 --out /app/out/bench --workers-list 2,4

audit: build
	mkdir -p $(OUT)
	docker run --rm --user $$(id -u):$$(id -g) -v $(OUT):/app/out -v $(abspath $(INPUT)):/data/input.jsonl:ro $(IMAGE) audit --input /data/input.jsonl --out /app/out/audit

local:
	PYTHONPATH=src $(PY) -m voiceguard run --calls $(CALLS) --seed $(SEED) --out $(OUT) --min-precision 0.95 --min-recall 0.90

local-test:
	$(PY) -m pytest -q

clean:
	rm -rf out .pytest_cache .hypothesis
