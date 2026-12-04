# Contributing to PacketLens

Thanks for helping. Bug reports, new detection ideas and pull requests are all welcome.

## Set up

```bash
git clone https://github.com/Ikmal1270/packetlens.git
cd packetlens
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Adding a detection

1. Add a scenario to `tests/pcapgen.py` that produces the attack, from a fixed seed.
2. Write a detector in `src/packetlens/detectors/`: subclass `Detector`, declare its `rules`, implement `observe(packet)` and `finish()`. Keep per-packet work O(1); the engine streams every packet through every detector.
3. Map it to a technique in `src/packetlens/mitre.py`.
4. Add thresholds to `DEFAULTS` in `config.py`, never hard-coded numbers.
5. Register it in `detectors/__init__.py`.
6. Test both sides: the attack is found with the right evidence, and `baseline` traffic stays clean.
7. Document it in `docs/detections.md` and the table in the README.

Every finding should explain what happened in plain words, show the evidence behind it, and say what to do next.

## Before you open a pull request

```bash
ruff check . && ruff format --check .
pytest
```

Never commit real captures: they can hold passwords and personal data. `.gitignore` blocks `*.pcap` outside `samples/`, and everything in `samples/` is synthetic.
