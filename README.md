# API Inventory - Module 1: Traffic Collector

Turns browser HAR recordings into a standard `.jsonl` file of events
(one JSON object per line) that later modules read.

## Setup
```
python -m venv venv
venv\Scripts\activate
pip install pytest
```

## Convert a HAR file
```
python -m collector.cli import-har samples\vampi_small.har --host localhost:5000
```
Output: `samples\vampi_small.jsonl`

Options:
- `--host localhost:5000`  keep only that host (repeatable)
- `--keep-all`            do not filter static files
- `-o path.jsonl`         choose the output file

## Run the tests
```
python -m pytest -v
```

## Layout
- `collector/models.py`       RawEvent (the standard event format)
- `collector/har_importer.py` HAR parser
- `collector/filters.py`      keep API traffic, drop static files
- `collector/cli.py`          command line
- `tests/`                    pytest tests

Only capture and analyze traffic from systems you own or are authorized to test.
