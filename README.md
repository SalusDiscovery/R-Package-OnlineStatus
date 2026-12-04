# OnlineStatus (`R-Package-OnlineStatus`)

Lightweight, non-blocking R telemetry package for publishing instrument status, package versions, run progress/ETAs, and completed-run summaries to Firebase Realtime Database (or any REST JSON endpoint).

## Installation

```r
remotes::install_github("SalusDiscovery/R-Package-OnlineStatus")
```

## Quick Start

```r
library(OnlineStatus)

init_online_status(
  endpoint_url = Sys.getenv("POP_TELEMETRY_URL"),
  auth_token   = Sys.getenv("POP_TELEMETRY_TOKEN"),
  instrument_id = "pop-proto-01",
  display_name  = "POP Prototype 1 (Bench A)",
  color         = "#3B82F6"
)

set_status("Imaging", state = "RUNNING", details = list(
  "Current Frame" = 13,
  "Total Frames" = 40
))

flush_status()
```
