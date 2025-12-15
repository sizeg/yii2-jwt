---
name: Исправление багов и миграция на lcobucci/jwt 5.x
overview: Исправление трех критических багов в текущей реализации (LocalFileReference API, leeway support, validate() method), затем миграция на версию 5.x с сохранением обратной совместимости.
todos:
  - id: fix-local-file-reference
    content: "Bug 1: Заменить LocalFileReference::file() на InMemory::file() в Jwt.php (строки 84 и 161)"
    status: completed
  - id: fix-leeway-support
    content: "Bug 2: Добавить поддержку leeway - setLeeway() в ValidationDataWrapper, передача leeway из JwtValidationData, применение в getValidationConstraints()"
    status: completed
  - id: fix-validate-method
    content: "Bug 3: Исправить TokenAdapter::validate() чтобы использовать переданный validationData параметр"
    status: completed
  - id: update-composer-5x
    content: "Обновить composer.json: lcobucci/jwt до ~5.0 после исправления багов"
    status: completed
    dependencies:
      - fix-local-file-reference
      - fix-leeway-support
      - fix-validate-method
  - id: verify-compatibility
    content: Проверить совместимость с 5.x API и запустить тесты
    status: completed
    dependencies:
      - update-composer-5x
---

# Исправление багов и миграция на lcobucci/jwt 5.x

## Цель

Исправить критические баги в текущей реализации для версии 4.x, затем обновить до версии 5.x с сохранением обратной совместимости.

## Исправляемые баги

### Bug 1: LocalFileReference::file() не принимает passphrase

- **Проблема**: `LocalFileReference::file()` в 4.x не принимает `passphrase` как второй параметр
- **Места**: `Jwt.php:161` и `Jwt.php:84`
- **Решение**: Заменить `LocalFileReference::file()` на `InMemory::file()`, который поддерживает passphrase

### Bug 2: Leeway не передается в ValidationDataWrapper

- **Проблема**: Свойство `$leeway` из `JwtValidationData` не передается в `ValidationDataWrapper`
- **Места**: `JwtValidationData.php:44-50`, `ValidationDataWrapper.php:36-38`
- **Решение**: 
- Добавить метод `setLeeway()` в `ValidationDataWrapper`
- Передавать leeway при создании wrapper в `JwtValidationData::getValidationData()`
- Применить leeway в `getValidationConstraints()` через кастомный Clock или Constraint

### Bug 3: TokenAdapter::validate() игнорирует параметр

- **Проблема**: Метод `validate($validationData)` игнорирует параметр и всегда использует пустой wrapper
- **Места**: `TokenAdapter.php:86-93`
- **Решение**: Передавать параметр `$validationData` в `validateToken()` или использовать его для создания Constraints

## Изменения по файлам

### 1. Jwt.php

- **Строка 84**: Заменить `LocalFileReference::file($filePath)` на `InMemory::file($filePath)`
- **Строка 161**: Заменить `LocalFileReference::file($filePath, $passphrase)` на `InMemory::file($filePath, $passphrase)`
- **getValidationConstraints()**: Добавить поддержку leeway через кастомный Clock или Constraint

### 2. ValidationDataWrapper.php

- Добавить метод `setLeeway($leeway)` для установки leeway
- Убедиться, что leeway используется при создании Constraints

### 3. JwtValidationData.php

- Передавать `$leeway` в `ValidationDataWrapper` при создании через `setLeeway()`

### 4. TokenAdapter.php

- Исправить метод `validate($validationData)` чтобы использовать переданный параметр или передавать его в `validateToken()`

### 5. composer.json

- Обновить `"lcobucci/jwt": "~5.0"` после исправления багов

## Миграция на 5.x

После исправления багов:

1. Проверить совместимость с 5.x API
2. Обновить composer.json
3. Проверить, что все работает корректно