# Ponytail Codebase Audit

Результаты аудита кодовой базы на предмет избыточной сложности, бойлерплейта и over-engineering.

## Находки (ранжировано по потенциалу сокращения)

- `shrink:` дублирование определения флагов хранилища/S3 и парсинга env-дефолтов (~70 строк одинакового бойлерплейта). Вынести в общий хелпер привязки флагов конфигурации. [cmd/plan.go, cmd/apply.go]
- `delete:` локальные shadow-флаги `--json` в каждой подкоманде при наличии уже объявленного персистентного `jsonOutput` в руте. Читать `jsonOutput` напрямую из rootCmd. [cmd/backup.go, cmd/drill.go, cmd/restore.go, cmd/plan.go, cmd/apply.go]
- `yagni:` отдельный тип `ApplyError`, один в один дублирующий поля и поведение `domain.OpError`. Использовать напрямую `domain.OpError`. [internal/executor/report.go, internal/output/json.go]
- `yagni:` интерфейс `Planner` с единственной реализацией `DefaultPlanner` и нулём внешних вызовов. Выпилить интерфейс, юзать `*DefaultPlanner` напрямую. [internal/planner/planner.go]
- `yagni:` одноинтерфейсные файлы-пустышки `PostgresInspector` и `PgBackRestInspector` с одной реализацией. Схлопнуть в `inspect.go` либо вызывать конкретные инспекторы напрямую. [internal/postgres/discover.go, internal/pgbackrest/discover.go]
- `shrink:` 6 штук идентичных функций `Render*JSON`, тупо повторяющих `json.NewEncoder` + `SetIndent`. Заменить одной обобщённой `RenderJSON[T any]` или сериализовать по месту. [internal/output/*.go]
- `yagni:` интерфейсы с ровно одной реализацией `Discoverer`, `Evaluator`, `recovery.Inspector`. Использовать конкретные структуры без лишней прослойки. [internal/discovery/discovery.go, internal/health/evaluator.go, internal/recovery/inspect.go]
- `delete:` пустые файлы `doc.go` из 2 строк без нормальной документации. Удалить нахрен. [internal/output/doc.go, internal/pgbackrest/doc.go, internal/postgres/doc.go, internal/recovery/doc.go]
- `delete:` мёртвая функция `IsNormalExit`, никем не вызываемая во всей кодовой базе. Удалить. [internal/exec/runner.go]
- `shrink:` обёртка `AsExitError`. Заменить прямым вызовом стандартного `errors.As(err, &exitErr)`. [internal/exec/runner.go]
- `delete:` псевдоним-алиас `ErrNotFound = exec.ErrNotFound`. Использовать напрямую `exec.ErrNotFound` из стандартной библиотеки. [internal/exec/runner.go]

**Итого:** net: -215 lines, -0 deps possible.
