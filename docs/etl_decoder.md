# Чтение исходного ETL и проверка событий

Декодер `collectors/TraceGuard.Etl` написан на C# и использует пакет Microsoft
TraceEvent 3.2.8. Для выполнения в Windows VM локально установлен .NET SDK
10.0.403 ARM64 в `C:\TraceGuardLab\dotnet`. Проект собирался и выполнялся в этой VM.

TraceEvent читает исходный ETL, восстанавливает доступные имена файлов и PID
через состояние kernel parser и сохраняет FileIO, Process и Thread в JSONL.
Это ещё не полный сборщик системных вызовов: наблюдается выбранная файловая
телеметрия ETW. Остальные провайдеры не экспортируются этим декодером.

## Результат на записи 20261108T202406488Z

- Обработано 110 626 событий kernel parser, экспортировано 67 218.
- TraceEvent сообщил EventsLost = 0.
- Для PID 820 восстановлены 12 FileIO/Write с именами всех тестовых файлов,
  FileIO/Rename и FileIO/Delete.
- Метки записаны напрямую в UTC из TraceEvent, без преобразования XML tracerpt.
- По сравнению с журналом PowerShell все 13 Write/Delete сопоставляются по пути
  и операции. Строго внутрь интервалов before/after не попал ни один: ETW-метки
  позже after на 0,046–3,153 мс. Причина расхождения часов пока не установлена.
  Постоянная поправка и допуск не применяются. Задержку обнаружения по этим
  данным измерять рано.

Сырые данные: `decoded.jsonl`; вход анализатора: `normalized.jsonl`;
проверка: `validation.json`. Все находятся в каталоге записи в `recordings/`.

## Границы нормализации

`python3 -m traceguard.probe recordings/20261108T202406488Z` выдаёт 13 событий.
Использует PID, время запуска, путь и хеш EXE из метаданных именно этого
контролируемого сценария. Отбирает только события внутри интервала записи
и тестового каталога. При встрече реального Process/Start или Process/Stop
для того же PID прекращает доверять этому экземпляру. Rundown-события не
принимаются за запуск или завершение процесса.

Это ограниченный конвертер теста. Общий разбор экземпляров процессов ОС,
включая процессы, уже работавшие до начала записи, пока не реализован.
Полные пути EXE и времена запуска нельзя достоверно получить только из
имеющихся rundown-записей этой трассы.

Create может означать открытие существующего файла и не переводится в create.
Rename пока не переводится: у декодированного события отсутствует новый путь.
Write/Delete получают success=null: связывание с OperationEnd и NTSTATUS
ещё не реализовано. FileEvent принимает эти события как попытки операций.
Доли пропущенных/нерасшифрованных событий для всей ОС пока не оценивались.

Проверен запуск анализатора на реальных нормализованных событиях с отдельной
локальной probe-policy.json. Тестовые файлы попадают в защищаемый каталог.
Предупреждения здесь ожидаемы: политика не разрешает PowerShell, а массовая
запись легитимного сценария превышает порог. Это не оценка качества детектора.

## Сборка и запуск в Windows PowerShell

```powershell
$project = '\\Mac\Home\TraceGuard'
& C:\TraceGuardLab\dotnet\dotnet.exe build "$project\collectors\TraceGuard.Etl" -o C:\TraceGuardLab\decoder
& C:\TraceGuardLab\dotnet\dotnet.exe C:\TraceGuardLab\decoder\TraceGuard.Etl.dll C:\TraceGuardLab\Recordings\20261108T202406488Z\fileio.etl C:\TraceGuardLab\Recordings\20261108T202406488Z\decoded.jsonl
Copy-Item C:\TraceGuardLab\Recordings\20261108T202406488Z\decoded.jsonl "$project\recordings\20261108T202406488Z\decoded.jsonl"
```

Python поддерживает .NET-метки с семью знаками после запятой; для datetime
точность усекается до микросекунд. В JSONL остаётся исходная строка времени,
а в decoded.jsonl также сохранён QPC для последующей проверки часов.

Следующий эксперимент должен запускать тестовую нагрузку отдельным процессом
после старта записи, сохранить снимок процессов до записи и пары UTC/QPC
до и после нагрузки. Это позволит проверить запуск процесса по ETW и
выяснить происхождение расхождения часов.

Основа реализации: [руководство Microsoft TraceEvent](https://github.com/microsoft/perfview/blob/main/documentation/TraceEvent/TraceEventProgrammersGuide.md)
и [kernel parser](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs).
