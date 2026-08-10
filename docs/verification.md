# MVP verification record

Environment: Windows, Python 3.14.4

## Static checks

```powershell
.\.venv\Scripts\python.exe -m ruff check .
```

```text
All checks passed!
```

Exit status: `0`

## Automated tests

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=scopeguard --cov-report=term-missing
```

```text
15 passed in 0.41s
TOTAL 261 statements, 35 missed, 87% coverage
```

Exit status: `0`

## Allowed targets

```powershell
.\.venv\Scripts\python.exe -m scopeguard.cli check app.example.test 10.10.20.5 --scope examples\scope.yaml
```

```text
ALLOW app.example.test reason=matched allow rule rule=*.example.test
ALLOW 10.10.20.5 reason=matched allow rule rule=10.10.0.0/16
```

Exit status: `0`

## Denied targets

```powershell
.\.venv\Scripts\python.exe -m scopeguard.cli check admin.example.test external.test --scope examples\scope.yaml
```

```text
DENY  admin.example.test reason=matched deny rule rule=admin.example.test
DENY  external.test reason=no allow rule matched
```

Exit status: `2`

## Normalization

```powershell
.\.venv\Scripts\python.exe -m scopeguard.cli normalize 'HTTPS://Example.TEST:443/a/../users/#fragment'
```

```text
https://example.test/users/
```

Exit status: `0`

