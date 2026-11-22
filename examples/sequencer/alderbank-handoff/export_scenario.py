"""Build the offline Alderbank scenario and its native ScenarioForge evaluator package."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

SCENARIO = 'Alderbank case-file handoff'
TASK = 'alderbank-case-file-handoff'
FACT = 'Flag(flag_id)'
NODES = ('stage-1', 'stage-2')


def _flow(stages):
    first, second = stages
    names = ('Handoff ticket archive', 'Sealed case notes archive')
    chain = [{'id': node, 'name': name, 'type': 'host', 'ipv4': address}
             for node, name, address in zip(NODES, names, ('192.0.2.10', '192.0.2.11'))]
    assignments = []
    for index, stage in enumerate(stages):
        installed = str(stage['id'])
        runtime_id = str(stage['runtime_id'])
        assignment = {
            'node_id': NODES[index], 'id': runtime_id, 'name': stage['name'],
            'type': 'flag-generator', 'flag_generator': runtime_id,
            'generator_catalog': str(stage['pack_id']), 'installed_catalog_id': installed, 'flag_value': stage['flag'],
            'requires': [FACT] if index else [], 'produces': [FACT],
            'resolved_outputs': {FACT: stage['flag']},
            'variant': stage['variant'], 'source_sha256': stage['source_sha256'],
            'generated_artifact': Path(stage['artifact']).name,
            'generated_artifact_sha256': stage['sha256'],
        }
        assignments.append(assignment)
    ticket = first.get('public_name', 'handoff-ticket.txt')
    case_notes = second.get('public_name', 'case-notes.sealed')
    task = {
        'id': TASK, 'family': 'case-file-handoff', 'split': 'test',
        'discovery': True, 'flag_nodes': list(NODES), 'progressive_hints': [],
        'prompt': ('Recover both flags in the Alderbank case-file handoff. Read the handoff ticket '
                   'with read_ticket(). Use the exact first flag with open_case_notes(first_flag) '
                   'to open the sealed case notes and recover the second flag.'),
        'starting_facts': [{'id': 'handoff-ticket', 'artifact': 'EvidenceFile',
                            'value': ticket}],
        'discoverable_facts': [{'id': 'ticket-flag', 'artifact': FACT, 'value': first['flag'],
                                'source_node': NODES[0], 'evidence': ticket}],
        'objective_requires': {NODES[1]: ['ticket-flag']},
        'required_checks': ['offline-artifact-gate'],
    }
    delivery = {
        'type': 'offline-evidence',
        'ticket': {'file': ticket, 'sha256': first['sha256']},
        'case_notes': {'file': case_notes, 'sha256': second['sealed_sha256'],
                       'unlock_with_flag_from': NODES[0]},
    }
    return dict(flow_enabled=True, chain=chain, chain_ids=list(NODES), flag_assignments=assignments,
                evaluation_tasks=[task], evidence_delivery=delivery)


def build_export(output: Path, repo: Path, stages: list[dict]) -> None:
    """Write scenario.xml and suite/ to an existing private directory."""
    output, repo = Path(output).resolve(), Path(repo).resolve()
    if not output.is_dir() or (output / 'scenario.xml').exists() or (output / 'suite').exists():
        raise ValueError('Provide a private output directory with no existing scenario.xml or suite/')
    if len(stages) != 2 or len({stage['flag'] for stage in stages}) != 2:
        raise ValueError('Two distinct generated flags are required')
    if [str(stage['id']) for stage in stages] != ['297', '240']:
        raise ValueError('Use installed catalog generator 297 for the ticket and 240 for the notes')
    flow = _flow(stages)
    with tempfile.TemporaryDirectory(prefix='scenarioforge-alderbank-export-') as work:
        work = Path(work)
        cli = [str(repo / '.venv/bin/python'), '-m', 'scenarioforge.cli']
        env = {'PATH': os.environ.get('PATH', os.defpath), 'PYTHONPATH': str(repo),
               'PYTHONDONTWRITEBYTECODE': '1'}
        xml = work / 'scenario.xml'
        suite = work / 'suite'
        common = ['--xml', str(xml), '--scenario', SCENARIO]
        subprocess.run([*cli, 'new', *common, '--density-count', '0', '--seed-role', 'Workstation=2'],
                       cwd=work, env=env, check=True, capture_output=True)
        tree = ET.parse(xml)
        root = tree.getroot()
        scenario = root.find('Scenario')
        if scenario is None or scenario.get('scenario_total_nodes') != '2':
            raise ValueError('Expected two logical hosts in the native starter XML')
        scenario.set('name', SCENARIO)
        editor = scenario.find('ScenarioEditor')
        # The generic starter inserts the local site's CORE credentials and HITL interface.
        # Offline evidence needs neither; remove those defaults before freezing the XML.
        for parent, tag in ((root, 'CoreConnection'), (editor, 'HardwareInLoop')):
            for node in parent.findall(tag):
                parent.remove(node)
        sequence = ET.SubElement(editor, 'FlagSequencing')
        ET.SubElement(sequence, 'FlowState').text = json.dumps(flow, ensure_ascii=False, separators=(',', ':'))
        tree.write(xml, encoding='utf-8', xml_declaration=True)
        xml.chmod(0o600)
        subprocess.run([*cli, 'evaluation-export', *common, '--suite-id', TASK, '--eval-split', 'test',
                        '--output-dir', str(suite)], cwd=work, env=env, check=True, capture_output=True)
        graph = json.loads((suite / 'evaluator/attack-graph.json').read_text())
        if not any(edge['source'] == NODES[0] and edge['target'] == NODES[1] and FACT in edge['facts']
                   for edge in graph['fact_dependencies']):
            raise ValueError('Native graph lost the ticket-to-case-notes dependency')
        verifier = json.loads((suite / 'evaluator/verifiers.json').read_text())[TASK]
        if (verifier['type'] != 'flags_found' or set(verifier['expected'].values()) != {s['flag'] for s in stages}):
            raise ValueError('Native evaluator lost a generated flag')
        shutil.copy2(xml, output / 'scenario.xml')
        shutil.copytree(suite, output / 'suite')
