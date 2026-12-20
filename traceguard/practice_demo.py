"""Короткая демонстрация двух решений v2 по сохранённым трассам Windows."""
from pathlib import Path

import joblib

from .collection_v2 import digest
from .ml import predict_windows
from .native_suite import load
from .sequences import read_rows


def explain(recordings):
    folder = recordings / 'isolation-forest-v2-pilot'
    freeze = load(folder/'freeze.json')
    if digest(folder/'model.joblib') != freeze['model_sha256']:
        raise ValueError('Хеш модели отличается от зафиксированного')
    model = joblib.load(folder/'model.joblib')
    holdout = load(recordings/'benign-v2-holdout/report.json')
    timing = load(recordings/'v2-live-timing/report.json')
    benign_group = next(p['group'] for p in holdout['profiles'] if p['profile']['id'] == 'test-large')
    simulation_group = timing['trials'][0]['group']
    for group, scenario, description in [(benign_group, 'tar_extract', 'Обычная распаковка 80 файлов'),
                                         (simulation_group, 'simulation-32', 'Имитация изменения 32 файлов')]:
        directory = recordings/group
        report = load(directory/'live-ai-report.json')
        if not report['validation_passed'] or report['model_sha256'] != freeze['model_sha256']:
            raise ValueError('Нужна проверенная запись этой версии модели')
        section = next(s for s in report['scenarios'] if s['scenario'] == scenario)
        window_path = directory/'ai-windows.jsonl'
        if digest(window_path) != report['source_sha256'][window_path.name]:
            raise ValueError('Записанные окна изменились')
        windows = read_rows(window_path)
        if report.get('benign_evaluation') is not None:
            native = load(directory/'native-audit.json')
            instance = next(s['process_instance'] for s in native['scenarios'] if s['scenario'] == scenario)
            selected = [w for w in windows if w['quality']['eligible_for_model'] and
                        w['window']['metadata']['process_instance'] == instance]
        else:
            ids = {p['prediction_id'] for p in section['predictions']}
            selected = [w for w in windows if w['window_id'] in ids]
        if not selected:
            raise ValueError('Окна сценария отсутствуют')
        scores = predict_windows(model, [w['window'] for w in selected])
        print(description)
        print('  Запись', group)
        for item, score in zip(selected, scores):
            features = item['window']['features']
            verdict = 'тревога' if score['is_anomaly'] else 'без тревоги'
            print(f"  Окно {item['window_id']}. Записей {features['write_count']}, "
                  f"переименований {features['rename_count']}, путей {features['distinct_source_paths']}.")
            print(f"  Оценка {score['decision_function']:.5f}, порог {model['decision_threshold']:.5f}, {verdict}.")

    print('Модель v2 на имитациях. Задержка измерена до получения тревоги в Windows.')
    for label, series, response in [('Фиксированное ожидание', 'v2-live-timing', 'cooperative-pairs'),
                                    ('Ранний выпуск окон', 'early-timing', 'cooperative-early')]:
        report = load(recordings / series / 'report.json')
        if report['model_sha256'] != freeze['model_sha256'] or report['validated'] != report['planned']:
            raise ValueError('Неполная серия или другая версия модели')
        summary = report['summary']
        trials = [row for name, row in summary.items() if name.startswith('simulation-')]
        total = sum(row['evaluated'] for row in trials)
        detected = sum(row['v2_alerts'] for row in trials)
        timely = sum(row['v2_before_last_action'] for row in trials)
        delay = summary['simulation-128']['v2_median_ms_among_alerts']
        latency = f'{delay / 1000:.2f} с' if delay is not None else 'нет тревог'
        print(f'{label}. Тревог {detected}/{total}, до завершения {timely}/{total}. '
              f'Медиана на 128 файлах — {latency}.')
        print('  Отдельный опыт. Тестовая программа сама прерывает работу по правилу переименований.')
        for pair in load(recordings / response / 'report.json')['pairs']:
            compare = {s['scenario']: s for s in pair['scenarios']}
            active = compare['respond']
            print(f"  {pair['order']}: без остановки изменено {compare['observe']['changed']}/32, "
                  f"с остановкой {active['changed']}/32, сохранилось {active['intact']}/32.")

    rapid = load(recordings / 'rapid-v1/report.json')
    stats = rapid['totals']
    print('Ранние предупреждения в отдельной серии с тем же порогом v2')
    print(f"  Модель заметила {stats['detected']['v2']}/{stats['simulations']} имитаций. "
          f"С правилом — {stats['detected']['combined']}/{stats['simulations']}, "
          f"до завершения — {stats['timely']}/{stats['simulations']}.")
    print(f"  На медленных имитациях медиана до сигнала {stats['paced_median_ms']/1000:.2f} с. "
          f"Ложных тревог {stats['false_alarms']['combined']}/{stats['benign']}.")
    for pair in rapid['pairs']:
        active = next(x for x in pair['scenarios'] if x['scenario'] == 'respond')
        print(f"  {pair['order']} — генератор сам остановился через {active['receipt_ms']/1000:.2f} с. "
              f"Сохранилось {active['intact']}/32.")
    priority = load(recordings / 'priority-v1/report.json')['totals']
    print('Новые запуски с разделением по срочности')
    for key, title in [('v2', 'Только модель'), ('combined', 'Все сигналы'), ('urgent', 'Срочные')]:
        print(f"  {title} — обнаружено {priority['detected'][key]}/{priority['simulations']}, "
              f"ложных тревог {priority['false_alarms'][key]}/{priority['benign']}.")


if __name__ == '__main__':
    explain(Path('recordings'))
