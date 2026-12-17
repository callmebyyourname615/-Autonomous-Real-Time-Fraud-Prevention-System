.PHONY: build run test
build:
	python3 scripts/dev.py build

run:
	python3 scripts/dev.py run

test:
	python3 scripts/dev.py test
