#!/usr/bin/env python3
"""Copy exact contract artifacts from a sealed shared-core revision.
Checkpoint owned outputs before invoking. This script never edits schema JSON.
"""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--core-revision')
parser.add_argument('--check', action='store_true', help='verify copies and recorded hashes without rewriting files')
args = parser.parse_args()
manifest_path = root / 'tests/fixtures/chat-artifact-provenance.json'
if not args.core_revision:
    if not args.check:
        parser.error('--core-revision is required when synchronizing artifacts')
    args.core_revision = json.loads(manifest_path.read_bytes())['coreRevision']
revision = subprocess.check_output(['jj','--ignore-working-copy','log','-r',args.core_revision,'--no-graph','-T','commit_id','--limit','1'],cwd=root.parent/'catbird-mls',text=True).strip()
artifacts = {
 'src/generated/blue.catbird.chat.defs.json':'src/orchestrator/generated/blue.catbird.chat.defs.json',
 'tests/fixtures/mls_chat_signing_domain_vectors.json':'src/orchestrator/generated/mls_chat_signing_domain_vectors.json',
 'tests/fixtures/mls_chat_contract_vectors.json':'src/orchestrator/generated/mls_chat_contract_vectors.json',
 'tests/fixtures/mls_chat_control_fingerprint_source.json':'src/orchestrator/generated/mls_chat_control_fingerprint_source.json',
}
manifest={'coreRevision':revision,'artifacts':[]}
collected=[]
for target,source in artifacts.items():
 data=subprocess.check_output(['jj','--ignore-working-copy','file','show','-r',revision,source],cwd=root.parent/'catbird-mls')
 json.loads(data)
 collected.append((target,data))
 manifest['artifacts'].append({'target':target,'source':source,'sha256':hashlib.sha256(data).hexdigest()})
if args.check:
    recorded = json.loads(manifest_path.read_bytes())
    changed = [target for target, data in collected if (root / target).read_bytes() != data]
    if any(recorded.get(k) != v for k, v in manifest.items()):
        changed.append(str(manifest_path))
    if recorded.get('wasmPackage', {}).get('coreRevision') != revision:
        changed.append('wasmPackage.coreRevision')
    if changed:
        raise SystemExit('Contract drift: ' + ', '.join(changed))
    print(f'Verified {len(collected)} exact artifacts from {revision}')
    raise SystemExit(0)
for target,data in collected:
 (root/target).write_bytes(data)
# Keep the recorded pkg/ build provenance; the provenance test fails until a rebuild
# from the new revision updates wasmPackage.coreRevision to match.
if manifest_path.exists():
 previous=json.loads(manifest_path.read_text())
 if 'wasmPackage' in previous:
  manifest['wasmPackage']=previous['wasmPackage']
manifest_path.write_text(json.dumps(manifest,indent=2)+'\n')
print(f'Synchronized {len(collected)} exact artifacts from {revision}')
