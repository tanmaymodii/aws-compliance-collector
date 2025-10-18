VENV ?= .venv
PYTHON ?= python3.11
REGIONS ?= us-east-1,us-west-2
EVENT_DIR ?= events/incoming

.PHONY: setup run-baseline run-events lint test

setup:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip pip-tools
	$(VENV)/bin/pip-compile requirements.in
	$(VENV)/bin/pip-compile dev-requirements.in -o dev-requirements.txt
	$(VENV)/bin/pip install -r dev-requirements.txt
	[ -f .env ] || cp .env.example .env

run-baseline:
	$(VENV)/bin/python -m aws_live.cli baseline --regions $(REGIONS)

run-events:
	mkdir -p $(EVENT_DIR)/processed
	while true; do \
		for f in $$(find $(EVENT_DIR) -maxdepth 1 -type f -name '*.json'); do \
			dest=$(EVENT_DIR)/processed/$$(basename $$f); \
			if [ ! -f $$dest ]; then \
				echo "Processing $$f"; \
				$(VENV)/bin/python -m aws_live.cli ingest-event --file $$f; \
				mv $$f $$dest; \
			fi; \
		done; \
		sleep 2; \
	done

lint:
	$(VENV)/bin/ruff check aws_live
	$(VENV)/bin/black --check aws_live

test:
	$(VENV)/bin/python -m pytest
