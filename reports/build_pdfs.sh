#!/usr/bin/env bash
# Build the submission PDFs from Markdown. Requires: pandoc + weasyprint.
#   pip install weasyprint && sudo apt-get install -y pandoc
# Submission names: the team has no numeric team ID, so the team name is used: Team_CyberPulse_CNC###_Report.pdf.
# Usage: bash reports/build_pdfs.sh [name filter]     e.g. bash reports/build_pdfs.sh CNC4
set -euo pipefail
cd "$(dirname "$0")"
declare -A MAP=(
  [CNC418_RedTeam_Report.md]="Team_CyberPulse_CNC418_Report"
  [CNC411_BlueTeam_Report.md]="Team_CyberPulse_CNC411_Report"
  [CNC419_GRC_Report.md]="Team_CyberPulse_CNC419_Report"
  [../docs/submission/SRS.md]="Team_CyberPulse_SRS"
  [../docs/submission/Business_Model_Canvas.md]="Team_CyberPulse_Business_Model_Canvas"
  [Bonus_Integration_WriteUp.md]="Team_CyberPulse_Bonus_Integration"
)
fail=0
for src in "${!MAP[@]}"; do
  name="${MAP[$src]}"
  [[ "$name" == *"${1:-}"* ]] || continue
  html="$(mktemp -p . --suffix=.html)"   # beside the images, so relative paths resolve
  if pandoc "$src" -s --css=pdf/style.css --metadata pagetitle="$name" -o "$html" \
     && weasyprint -q "$html" "pdf/$name.pdf"; then echo "built reports/pdf/$name.pdf"
  else echo "FAILED $src" >&2; fail=1; fi
  rm -f "$html"
done
exit $fail
