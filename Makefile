.PHONY: up demo witness test down
up:
	docker compose up --build -d --wait
demo:
	@docker compose build benchmark >&2
	@docker compose run --rm -T benchmark
witness:
	@docker compose build witness >&2
	@docker compose run --rm -T witness
test:
	python3 -m unittest discover -s tests -v
down:
	docker compose down
