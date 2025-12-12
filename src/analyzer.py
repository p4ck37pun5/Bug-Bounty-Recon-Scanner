import json
import os
from pathlib import Path
import glob

def main():
    storage_dir = Path('./storage/datasets/default')
    if not storage_dir.exists():
        print("No local dataset directory found, skipping Python analysis.")
        return
    
    # Find all dataset JSON files
    dataset_files = list(storage_dir.glob('*.json'))
    if not dataset_files:
        print("No dataset files found, skipping Python analysis.")
        return
    
    items = []
    for file_path in dataset_files:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                item = json.load(f)
                # Ensure it's a dict, skip if string
                if isinstance(item, dict):
                    items.append(item)
        except (json.JSONDecodeError, Exception) as e:
            print(f"Error reading {file_path}: {e}")
            continue
    
    high_risk = [i for i in items if i.get('riskScore', 0) >= 70]
    print(f"High-risk URLs: {len(high_risk)}")
    for item in high_risk[:10]:
        print(f"- {item.get('url', 'unknown')} | score={item.get('riskScore', 0)} | tags={','.join(item.get('riskTags', []))}")

if __name__ == '__main__':
    main()