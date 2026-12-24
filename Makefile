PYTHON ?= python

.PHONY: help install lint test js-check check migrate run worker compose-up compose-down

help:
	@echo "SentinelCI Developer Targets:"
	@echo "  make install       Install base + dev Python dependencies"
	@echo "  make lint          Run flake8 across app, sentinelci_core, worker, alembic, scripts"
	@echo "  make test          Run pytest suite with coverage"
	@echo "  make js-check      Verify app/dashboard/app.js syntax with Node"
	@echo "  make check         Run lint + js-check + test"
	@echo "  make migrate       Apply Alembic database migrations to head"
	@echo "  make run           Start FastAPI control plane on 127.0.0.1:8000"
	@echo "  make worker        Start pull-only SentinelCI worker agent"
	@echo "  make compose-up    Start local PostgreSQL + LocalStack + API + Proxy stack"
	@echo "  make compose-down  Stop local Docker Compose stack"

install:
	$(PYTHON) -m pip install -r requirements/dev.txt

lint:
	$(PYTHON) scripts/dev.py lint

test:
	$(PYTHON) scripts/dev.py test

js-check:
	$(PYTHON) scripts/dev.py js-check

check:
	$(PYTHON) scripts/dev.py check

migrate:
	$(PYTHON) scripts/dev.py migrate

run:
	$(PYTHON) scripts/dev.py run

worker:
	$(PYTHON) scripts/dev.py worker

compose-up:
	docker compose -f docker-compose.demo.yml up -d --build

compose-down:
	docker compose -f docker-compose.demo.yml down
