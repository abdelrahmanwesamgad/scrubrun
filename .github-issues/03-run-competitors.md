Labels: benchmark, help wanted

# Run the suite against other wrappers and publish results

Install and configure other tools (`op run`, varlock, paperfoot/api-key-manager, mirage-proxy, others) and run `scrubrun redteam --cmd '<their command>'` with the fake secret from the report header. Record tool version, exact command and configuration, and the table in `docs/results/<tool>.md`. Report false failures (a tool configured wrongly) as suite bugs. Be fair: some tools have a different threat model.
