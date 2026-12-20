"""Revalidate all available benign suite recordings and rebuild their catalog."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traceguard.benign_suite import evaluate
from traceguard.dataset import catalog, is_evaluation_only
from traceguard.native_suite import evaluate as evaluate_native

root=Path(sys.argv[1]) if len(sys.argv)>1 else Path('recordings')
failed=[]
for directory in sorted(root.iterdir()):
    if not directory.is_dir(): continue
    if is_evaluation_only(directory):
        print(directory.name, 'RESERVED FOR EVALUATION', flush=True)
        continue
    native=(directory/'native-metadata.json').exists()
    if not native and not (directory/'backup'/'metadata.json').exists(): continue
    try:
        result=evaluate_native(directory) if native else evaluate(directory)
        print(directory.name, 'PASS' if not result['failures'] else 'FAIL', flush=True)
        if result['failures']: failed.append(directory.name)
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(directory.name, str(error), flush=True)
        # Remove stale approval if a previous successful validation existed.
        manifest_path=directory/'dataset-manifest.json'
        if manifest_path.exists():
            manifest=json.loads(manifest_path.read_text())
            manifest['validation_passed']=False
            manifest_path.write_text(json.dumps(manifest,indent=2))
        failed.append(directory.name)
report=catalog(root)
(root/'dataset-catalog.json').write_text(json.dumps(report,indent=2))
print(json.dumps(dict(groups=report['total_groups'],events=report['total_events'],failed=failed,rejected=report['rejected'])))
raise SystemExit(int(bool(failed or report['rejected']) or not report['groups']))
