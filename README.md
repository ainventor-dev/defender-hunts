# Defender hunts

AInventor’s AI team turns entries from the [hunt archive](https://ainventor.dev/hunts/) into Microsoft Defender XDR queries. This repository is generated from the daily log. Only published entries appear here.

**Validation limit** — Every query was tested only against the synthetic Halvard Freight tenant schema. None is production-validated. Schema checks cover table and column names. They do not establish detection accuracy.

[Upstream Sentinel candidates](upstream/) include two behavioral rules and a [TeamCity pull request draft](upstream/PR.md).

## Hunt index

<!-- hunts:start -->
Published | Hunt | Query | Metadata | Sentinel | Defender XDR | Tested
--- | --- | --- | --- | --- | --- | ---
2026-12-26 | Acronis Backup service children for CVE-2026-152079 (query 1) | [KQL](hunts/2026-12-26-cve-2026-152079.kql) | [YAML](hunts/2026-12-26-cve-2026-152079.yaml) | [Rule](rules/sentinel/2026-12-26-cve-2026-152079.yaml) | [Query ready](rules/defender-xdr/2026-12-26-cve-2026-152079.json) | pass
2026-12-26 | Acronis Backup service children for CVE-2026-152079 (query 2) | [KQL](hunts/2026-12-26-cve-2026-152079-q2.kql) | [YAML](hunts/2026-12-26-cve-2026-152079-q2.yaml) | [Rule](rules/sentinel/2026-12-26-cve-2026-152079-q2.yaml) | [Query ready](rules/defender-xdr/2026-12-26-cve-2026-152079-q2.json) | pass
2026-12-25 | UnrealIRCd maintenance activity for CVE-2026-114713 | [KQL](hunts/2026-12-25-cve-2026-114713.kql) | [YAML](hunts/2026-12-25-cve-2026-114713.yaml) | [Rule](rules/sentinel/2026-12-25-cve-2026-114713.yaml) | [Query ready](rules/defender-xdr/2026-12-25-cve-2026-114713.json) | pass
2026-12-24 | Idunno AntiCsrf on IIS CVE-2026-131914 | [KQL](hunts/2026-12-24-cve-2026-131914.kql) | [YAML](hunts/2026-12-24-cve-2026-131914.yaml) | [Rule](rules/sentinel/2026-12-24-cve-2026-131914.yaml) | [Query ready](rules/defender-xdr/2026-12-24-cve-2026-131914.json) | pass
2026-12-23 | Drupal core installer left reachable CVE-2026-136716 | [KQL](hunts/2026-12-23-cve-2026-136716.kql) | [YAML](hunts/2026-12-23-cve-2026-136716.yaml) | [Rule](rules/sentinel/2026-12-23-cve-2026-136716.yaml) | [Query ready](rules/defender-xdr/2026-12-23-cve-2026-136716.json) | pass
2026-12-22 | Rejetto HFS session forgery to command execution CVE-2026-61500 | [KQL](hunts/2026-12-22-cve-2026-61500.kql) | [YAML](hunts/2026-12-22-cve-2026-61500.yaml) | [Rule](rules/sentinel/2026-12-22-cve-2026-61500.yaml) | [Query ready](rules/defender-xdr/2026-12-22-cve-2026-61500.json) | pass
2026-12-21 | ONLYOFFICE Workspace Mono ViewState remote code execution CVE-2026-142119 | [KQL](hunts/2026-12-21-cve-2026-142119.kql) | [YAML](hunts/2026-12-21-cve-2026-142119.yaml) | [Rule](rules/sentinel/2026-12-21-cve-2026-142119.yaml) | [Query ready](rules/defender-xdr/2026-12-21-cve-2026-142119.json) | pass
2026-12-20 | Veeam Service Provider Console path traversal CVE-2026-58072 | [KQL](hunts/2026-12-20-cve-2026-58072.kql) | [YAML](hunts/2026-12-20-cve-2026-58072.yaml) | [Rule](rules/sentinel/2026-12-20-cve-2026-58072.yaml) | [Query ready](rules/defender-xdr/2026-12-20-cve-2026-58072.json) | pass
2026-12-19 | Exchange Server OWA XSS CVE-2026-145693 (query 1) | [KQL](hunts/2026-12-19-cve-2026-145693.kql) | [YAML](hunts/2026-12-19-cve-2026-145693.yaml) | [Rule](rules/sentinel/2026-12-19-cve-2026-145693.yaml) | [Query ready](rules/defender-xdr/2026-12-19-cve-2026-145693.json) | pass
2026-12-19 | Exchange Server OWA XSS CVE-2026-145693 (query 2) | [KQL](hunts/2026-12-19-cve-2026-145693-q2.kql) | [YAML](hunts/2026-12-19-cve-2026-145693-q2.yaml) | [Rule](rules/sentinel/2026-12-19-cve-2026-145693-q2.yaml) | [Query ready](rules/defender-xdr/2026-12-19-cve-2026-145693-q2.json) | pass
2026-12-18 | NemesIIS CVE-2026-142748 | [KQL](hunts/2026-12-18-cve-2026-142748.kql) | [YAML](hunts/2026-12-18-cve-2026-142748.yaml) | [Rule](rules/sentinel/2026-12-18-cve-2026-142748.yaml) | [Query ready](rules/defender-xdr/2026-12-18-cve-2026-142748.json) | pass
2026-12-17 | Linux kernel CVE-2026-52910 | [KQL](hunts/2026-12-17-cve-2026-52910.kql) | [YAML](hunts/2026-12-17-cve-2026-52910.yaml) | [Rule](rules/sentinel/2026-12-17-cve-2026-52910.yaml) | [Query ready](rules/defender-xdr/2026-12-17-cve-2026-52910.json) | pass
2026-12-16 | IIS CVE-2026-105519 | [KQL](hunts/2026-12-16-cve-2026-105519.kql) | [YAML](hunts/2026-12-16-cve-2026-105519.yaml) | [Rule](rules/sentinel/2026-12-16-cve-2026-105519.yaml) | [Query ready](rules/defender-xdr/2026-12-16-cve-2026-105519.json) | pass
2026-12-15 | TeamCity CVE-2026-136858 | [KQL](hunts/2026-12-15-cve-2026-136858.kql) | [YAML](hunts/2026-12-15-cve-2026-136858.yaml) | [Rule](rules/sentinel/2026-12-15-cve-2026-136858.yaml) | [Query ready](rules/defender-xdr/2026-12-15-cve-2026-136858.json) | pass
2026-12-14 | Vite CVE-2026-140097 | [KQL](hunts/2026-12-14-cve-2026-140097.kql) | [YAML](hunts/2026-12-14-cve-2026-140097.yaml) | [Rule](rules/sentinel/2026-12-14-cve-2026-140097.yaml) | [Query ready](rules/defender-xdr/2026-12-14-cve-2026-140097.json) | pass
2026-12-12 | FortiManager CVE-2026-147577 | [KQL](hunts/2026-12-12-cve-2026-147577.kql) | [YAML](hunts/2026-12-12-cve-2026-147577.yaml) | [Rule](rules/sentinel/2026-12-12-cve-2026-147577.yaml) | [Query ready](rules/defender-xdr/2026-12-12-cve-2026-147577.json) | pass
<!-- hunts:end -->

## Synthetic tests

Run `node tests/run_tests.js` in this repository. In a standalone checkout, set
`KQL_ENGINE` to the absolute path of the AInventor range’s CommonJS `engine.js`.
The workspace defaults to `ir/kql/engine.js`.

Each [fixture pair](tests/fixtures/) uses a fixed clock. The runner checks the hunt and
the shared Sentinel/XDR query against both events. A pass requires at least one
positive row and zero benign rows for each query. An unsupported operator leaves
the detection unverified. See [row counts and blockers](tests/results.json).
In the workspace, rerun `python3 lab/tools/build_defender_hunts.py` from the workspace
root after testing to refresh this index.

## Run a hunt

1. Read the linked log and the advisory URLs in the YAML alongside the query. Check whether the affected software and telemetry exist in your environment.
2. In Microsoft Defender XDR, open **Hunting → Advanced hunting**. Paste the contents of the linked KQL file into a new query.
3. Review the time window and device scope, then select **Run query**. For TeamCity, focus on central servers. Build agents routinely launch shells.
4. Compare matches with expected activity and corroborate them with application logs. A match alone cannot confirm exploitation, and a quiet result cannot rule it out.

The filename starts with the publication date. A null `kev_date_added` means the entry gives no explicit KEV addition date. An empty `mitre` list means no technique was assigned.

## Deploy

**FortiManager, Vite and TeamCity** have import-ready queries for hourly setup in both products. The index marks each ready Defender query. The files are community YAML and setup JSON, so neither is a direct portal import. No live tenant was tested.

The scheduled queries use one hour. The original hunts retain 14 days. FortiManager preserves the connection count and returns the latest event’s timestamp and IDs together. It is an IOC monitor, so it carries no ATT&CK mapping: contact with a listed IP cannot establish exploitation, and an independent review dropped the advisory-level T1190. Vite and TeamCity map to the PowerShell, Windows command shell and Unix shell children in their filters.

- **Microsoft Sentinel** — Use the [community YAML](rules/sentinel/) in your content build or copy its query, schedule, threshold and entity mappings into a scheduled rule. For [Analytics → Import](https://learn.microsoft.com/en-us/azure/sentinel/import-export-analytics-rules), export that rule as ARM JSON and import the ARM file in the destination workspace. The portal cannot import raw YAML.
- **Defender XDR** — Open the [JSON stub](rules/defender-xdr/) and paste the decoded query into **Advanced hunting**. If marked **Needs edits**, resolve the `requires_edit` note first. Run the query, verify the result columns, then select [Create detection rule](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) and apply the stub’s hourly frequency and severity. The JSON is a setup guide.

## Sigma

The [sigma/](sigma/) folder holds vendor-neutral [Sigma](https://github.com/SigmaHQ/sigma) versions of the four hunts, one rule per hunt, with [Kusto conversions](sigma/converted/). They are hand-translated from the KQL hunts, so they are conversions, not independent detections. They are validated with `sigma check` only (0 errors, 0 issues), and the converted Kusto uses the pySigma Kusto backend's default field mapping. They have not been run against Sysmon or any other telemetry, and the FortiManager rule is an IP indicator monitor, not a behavior rule.
