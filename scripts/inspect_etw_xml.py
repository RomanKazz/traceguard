"""Inspect tracerpt XML without inventing missing process or file associations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import xml.etree.ElementTree as ET

NS = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event',
      't': 'http://schemas.microsoft.com/win/2004/08/events/trace'}

def inspect(path, contains):
    counts = Counter()
    matches = []
    total = errors = 0
    for _, event in ET.iterparse(path, events=('end',)):
        if event.tag != '{%s}Event' % NS['e']:
            continue
        total += 1
        errors += event.find('e:ProcessingErrorData', NS) is not None
        data = {item.get('Name'): item.text for item in event.findall('e:EventData/e:Data', NS)}
        if any(contains.casefold() in (value or '').casefold() for value in data.values()):
            opcode = event.findtext('e:RenderingInfo/e:Opcode', default='unknown', namespaces=NS).strip()
            guid = event.findtext('t:ExtendedTracingInfo/t:EventGuid', namespaces=NS)
            counts[opcode] += 1
            time = event.find('e:System/e:TimeCreated', NS)
            execution = event.find('e:System/e:Execution', NS)
            matches.append({'opcode': opcode, 'event_guid': guid,
                            'raw_timestamp': time.get('SystemTime') if time is not None else None,
                            'execution': dict(execution.attrib) if execution is not None else {},
                            'data': data})
        event.clear()
    return {'xml_events': total, 'events_with_processing_error': errors,
            'path_filter': contains, 'matching_events': len(matches),
            'matching_opcodes': dict(counts), 'events': matches,
            'limitations': ['Path matches omit operations containing only object identifiers.',
                            'Execution PID is raw and is not a verified process attribution.',
                            'Timestamps are preserved verbatim; no timezone repair is applied.',
                            'This report is not normalized analyzer input.']}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('xml', type=Path)
    parser.add_argument('--contains', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.xml, args.contains)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({k: v for k, v in report.items() if k != 'events'}, ensure_ascii=False, indent=2))
