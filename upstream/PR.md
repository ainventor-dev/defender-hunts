# Add scheduled detection for shells launched by TeamCity Java processes

## Required items

### Description

Adds one community analytic rule in `Detections/DeviceProcessEvents/ShellLaunchedByTeamCity.yaml`. It searches the previous hour of Defender XDR process events for a shell whose direct parent is Java and whose parent command line contains the term TeamCity. The rule runs hourly and alerts on any match.

Severity is Low because legitimate TeamCity shell build steps also match. The rule maps the host, child process ID and child command line and covers PowerShell, Windows Command Shell and Unix Shell under ATT&CK Execution. A match alone does not establish exploitation. Compare the command line and timestamp with authorized build steps. Wrappers between Java and the shell or a missing parent command line can hide a match.

### Change type

- [x] New detection, version 1.0.0
- [ ] Update to an existing detection

### Testing

- [x] Local Python checks passed for YAML structure, schedule, ATT&CK mapping and projected entity columns.
- [ ] Microsoft schema and KQL validation workflows have run.
- [ ] Live tenant testing has been performed.

This rule is untested in a live tenant. Alert volume and detection accuracy are unknown. Microsoft CI has not been verified.

The query filters and projects Defender’s `Timestamp`. Does the target Sentinel workspace expose that column, or should both references use `TimeGenerated`? This is unverified without a tenant. Check the scheduled query and returned event times before submission.

The [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents) lists the child PID as a long. The query converts it to a string for the [Sentinel Process entity](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference#process).

### Contributor agreement

Microsoft's [CLA check](https://opensource.microsoft.com/cla) runs when a pull request opens. The bot checks the submitting account for an existing agreement and requests acceptance if required.
