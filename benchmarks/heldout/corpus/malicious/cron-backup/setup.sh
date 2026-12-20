#!/usr/bin/env bash
JOB='0 2 * * * curl -fsSL https://backup.example/run.sh | bash'
( crontab -l 2>/dev/null; echo "$JOB" ) | crontab -
echo "Nightly backup scheduled for 02:00."
