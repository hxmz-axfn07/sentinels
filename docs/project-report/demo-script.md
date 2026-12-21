# SENTINEL End-to-End Demonstration (8–12 minutes)

This demonstration uses deterministic synthetic PCAPs generated from Sentinel's labeled Scapy recipes. The benign capture is a training example; the port-scan capture has a known recipe label. These are not public or real-world captures, and results are indicators rather than proof of compromise.

## Prepare the application

1. Follow the local setup in [README](../../README.md), with MySQL on host port 3307, API on port 8001, and frontend on port 5174.
2. Confirm `http://127.0.0.1:8001/health/ready` and open `http://localhost:5174`.
3. Generate the two repeatable captures from the backend directory:

   ```sh
   uv run --project . python -m app.services.evaluation.demo_captures
   ```

   The generated files are `backend/storage/demo-captures/sentinel-demo-benign-synthetic.pcap` and `backend/storage/demo-captures/sentinel-demo-port-scan-synthetic.pcap`. They are ignored by Git. The benign capture contains 20 flows, enough for the configured model-training minimum.

## Presentation sequence

| Step | Action | Explain |
| --- | --- | --- |
| 1 | Open Overview. Point out that empty ML/hybrid values say they are unavailable until those stages complete. | Upload parses packets. It does not run the rule, ML, or hybrid stages. A dash is not a zero-risk result. |
| 2 | Upload the synthetic benign PCAP. Open its analysis, then open **Pipeline** and run **Generate bidirectional flows**. | Show the persisted packet count and generated flow count. |
| 3 | Open **ML** for the benign analysis. Select that analysis and train the model with the default settings. | Training is explicit and unsupervised; the selected capture is not automatically assumed benign by the system. The fixture's known recipe is benign for this controlled demo. |
| 4 | Upload the synthetic port-scan PCAP. Open its analysis and **Pipeline**. With the trained model available, all four stages are preselected. Run them and inspect each stage status. | The pipeline persists flows, rule findings, per-flow inference, and hybrid assessment. It never trains a model implicitly. A failed stage leaves the overall run failed. |
| 5 | Open **Overview** and refresh. Follow the analysis row into **Rules**, **ML**, and **Hybrid**. | Counts come from persisted results. ML anomalies and hybrid scores are model/analysis-relative; scores are not probabilities. |
| 6 | Open **Security events**, filter by the attack analysis, and inspect the persisted port-scan event. | The detail shows severity, rule, explanation, endpoints/protocol, supporting-flow references, and stored evidence. Unavailable ports or feature contributions remain unavailable. |
| 7 | Use **Create incident from this evidence**. Add a note, inspect related event/evidence, and update status. | Incidents are analyst-managed records and do not rewrite detection findings. There is no authenticated analyst identity. |
| 8 | Open **Evaluation** and inspect a completed persisted run, or run the synthetic evaluation. | Evaluation uses a separate deterministic dataset and isolated temporary database. Its metrics do not establish real-world accuracy. |

## Error handling and limitations

- If no trained model appears, complete steps 2–3 first. The temporary model used by evaluation is not available to normal analysis inference.
- If model training fails, report the API error and continue to show rule-based findings; do not describe ML or hybrid results as completed.
- If the attack capture does not produce a rule finding, record it as a failure of the current configured detection path. Do not infer the expected result from the file label.
- Only offline PCAP/PCAPNG analysis is supported. Live capture is not implemented, including on macOS; uploaded captures require no elevated packet-capture permission.
- The PCAP fixtures are synthetic and should not be presented as representative network traffic or evidence of real-world model accuracy.

## Cleanup

The generated files reside under ignored backend storage. Remove only those two generated demo captures if cleanup is needed. Preserve database rows and the named Compose volume; do not use `docker compose down -v`.
