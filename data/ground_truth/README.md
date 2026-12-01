# Ground truth files

One JSON file per test target, named `<domain>.json`, made with `python -m app.cli.import_ground_truth` from your Nessus Essentials / OpenVAS exports, then edited by hand (`present`, `absent`, `disputed`). See docs/ACCURACY_LAB.md. Do not commit exports that contain private data; these files hold only public test-target findings.
