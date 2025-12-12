import json
import os
from pathlib import Path

# Simple example: summarize high-risk findings from local storage during dev.
# On the Apify platform, dataset items are accessed via API instead.

def main():
  storage_dir = Path('./storage/datasets/default')
  items_file = storage_dir / '000000001.json'
  if not items_file.exists():
      print("No local dataset file found, skipping Python analysis.")
      return

  with open(items_file, 'r', encoding='utf-8') as f:
      items = json.load(f)

  high_risk = [i for i in items if i.get('riskScore', 0) >= 70]
  print(f"High-risk URLs: {len(high_risk)}")
  for item in high_risk[:10]:
      print(f"- {item.get('url')} | score={item.get('riskScore')} | tags={','.join(item.get('riskTags', []))}")

if __name__ == '__main__':
  main()
