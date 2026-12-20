#!/bin/bash
set -euo pipefail
aws s3 sync ./reports s3://acme-team-backups/reports
