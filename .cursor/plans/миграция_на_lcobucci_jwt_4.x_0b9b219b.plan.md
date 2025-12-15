---
name: ""
overview: ""
todos: []
---

# План миграции на lcobucci/jwt 4.x с сохранением обратной совместимости

## Цель

Обновить проект с версии `~3.4.0` до `~4.0` библиотеки `lcobucci/jwt`, сохранив полную обратную совместимость публичного API расширения для пользователей.

## Критические изменения в версии 4.x

1. **PHP 8.1+** - требуется обновление минимальной версии PHP
2. **Configuration объект** - централизованное управление компонентами JWT
3. **ValidationData удален** - заменен на систему Constraints
4. **API Token изменен** - `getClaim()` → `claims()->get()`, `getHeader()` → `headers()->get()`
5. **Key стал интерфейсом** - используется `InMemory` или `LocalFileReference`
6. **Builder immutable** - методы возвращают новые экземпляры

## Стратегия обратной совместимости

**ВАЖНО**: Все публичные методы и свойства классов `Jwt`, `JwtValidationData`, `JwtHttpBearerAuth` должны сохранить те же сигнатуры. Изменения будут только во внутренней реализации.

Для Token API будет создан адаптер-обертка, которая предоставляет старые методы `getClaim()` и `getHeader()` для обратной совместимости.

## Изменения по файлам

### 1. composer.json

- **Файл**: [composer.json](composer.json)
- **Изменения**:
  - Обновить `"lcobucci/jwt": "~4.0"`
  - Обновить минимальную версию PHP до `">=8.1"` (если поддерживается)
  - Добавить зависимость `"lcobucci/clock": "^2.0"` для ValidAt constraint

### 2. Создать TokenAdapter.php (новый файл)

- **Файл**: [TokenAdapter.php](TokenAdapter.php) (новый)
- **Назначение**: Обертка над Token из lcobucci/jwt 4.x для обратной совместимости
- **Методы**:
  - `getClaim($name)` - возвращает значение claim через `claims()->get($name)->value()`
  - `getHeader($name)` - возвращает значение header через `headers()->get($name)->toString()`
  - `getClaims()` - возвращает все claims
  - `getHeaders()` - возвращает все headers
  - `validate($validationData)` - делегирует в Jwt::validateToken()
  - `verify($signer, $key)` - делегирует в Jwt::verifyToken()
  - `__toString()` - возвращает строковое представление токена
  - Все остальные методы делегируются оригинальному Token объекту через __call()

### 3. JwtValidationData.php - переработка с сохранением API

- **Сохранить**: Публичные свойства `$currentTime`, `$leeway`
- **Сохранить**: Метод `getValidationData()` который возвращает объект с методами:
  - `setIssuer($issuer)`
  - `setAudience($audience)`
  - `setId($id)`
  - `setCurrentTime($time)`
- **Изменить**: Внутреннюю реализацию - вместо создания ValidationData объекта, сохранять параметры в свойствах класса и создавать wrapper объект для обратной совместимости

### 4. Jwt.php - изменения с сохранением публичного API

#### 4.1. Добавить Configuration (внутренне)

- Добавить свойство `protected $configuration` для хранения Configuration объекта
- Создать метод `protected getConfiguration()` для инициализации Configuration
- Определить тип signer (symmetric/asymmetric) на основе ключа

#### 4.2. getBuilder() - сохранить сигнатуру

- **Публичный API не меняется**: `public function getBuilder(Encoder $encoder = null, ClaimFactory $claimFactory = null)`
- **Внутренняя реализация**: Игнорировать параметры (deprecated в 4.x) и возвращать `$this->getConfiguration()->builder()`
- **Примечание**: Параметры можно игнорировать, так как в 4.x Builder получается через Configuration

#### 4.3. getParser() - сохранить сигнатуру

- **Публичный API не меняется**: `public function getParser(Decoder $decoder = null, ClaimFactory $claimFactory = null)`
- **Внутренняя реализация**: Игнорировать параметры и возвращать `$this->getConfiguration()->parser()`

#### 4.4. getValidationData() - сохранить API

- **Публичный API не меняется**: `public function getValidationData()`
- **Возвращаемое значение**: Объект с методами `setIssuer()`, `setAudience()`, `setId()`, `setCurrentTime()`
- **Внутренняя реализация**: Создавать wrapper объект ValidationDataWrapper, который сохраняет параметры и используется для создания Constraints

#### 4.5. getKey() - сохранить сигнатуру, изменить реализацию

- **Публичный API не меняется**: `public function getKey($content = null, $passphrase = null)`
- **Возвращаемый тип**: Должен быть совместим с интерфейсом `Lcobucci\JWT\Signer\Key`
- **Внутренняя реализация**: Использовать `InMemory::plainText()` для строковых ключей или `LocalFileReference::file()` для файлов

#### 4.6. validateToken() - сохранить сигнатуру

- **Публичный API не меняется**: `public function validateToken(Token $token, $currentTime = null)`
- **Внутренняя реализация**: 
  - Если передан TokenAdapter, извлечь оригинальный Token
  - Получить Constraints из ValidationData через новый метод `getValidationConstraints()`
  - Использовать `$configuration->validator()->validate($token, ...$constraints)`
  - Если указан `$currentTime`, создать кастомный Clock или Constraint

#### 4.7. verifyToken() - сохранить сигнатуру

- **Публичный API не меняется**: `public function verifyToken(Token $token)`
- **Внутренняя реализация**: 
  - Если передан TokenAdapter, извлечь оригинальный Token
  - Получить алгоритм через `$token->headers()->get('alg')->toString()`
  - Создать signer и использовать Configuration для верификации

#### 4.8. loadToken() - возвращать TokenAdapter

- **Публичный API не меняется**: `public function loadToken($token, $validate = true, $verify = true)`
- **Возвращаемое значение**: `TokenAdapter|null` (обертка над Token для обратной совместимости)
- **Внутренняя реализация**: Парсить токен через Configuration->parser(), обернуть в TokenAdapter

#### 4.9. Добавить защищенный метод getValidationConstraints()

- **Метод**: `protected function getValidationConstraints($validationDataWrapper, $currentTime = null)`
- **Назначение**: Преобразовать ValidationDataWrapper в массив Constraints для использования в validator

### 5. tests/JwtTest.php - обновление тестов

#### 5.1. Обновить getValidationData()

- Тесты могут продолжать использовать `setIssuer()`, `setAudience()`, `setId()` - API не меняется

#### 5.2. Обновить проверки валидации

- Тесты могут продолжать использовать `$jwt->validateToken($token)` - API не меняется
- Внутренне будет использоваться новая система Constraints

#### 5.3. Обновить использование Token

- Если тесты используют `$token->getClaim()` или `$token->getHeader()`, они продолжат работать через TokenAdapter

### 6. README.md - обновление документации (опционально)

- **Не обязательно обновлять** - все примеры должны продолжать работать
- Можно добавить примечание о том, что внутренне используется lcobucci/jwt 4.x
- Можно добавить информацию о TokenAdapter для продвинутых пользователей

## Детальная реализация TokenAdapter

```php
class TokenAdapter
{
    protected $token;
    protected $jwt; // ссылка на Jwt для validate/verify
    
    public function getClaim($name) {
        return $this->token->claims()->get($name)->value();
    }
    
    public function getHeader($name) {
        return $this->token->headers()->get($name)->toString();
    }
    
    public function getClaims() {
        return $this->token->claims();
    }
    
    public function getHeaders() {
        return $this->token->headers();
    }
    
    public function validate($validationData) {
        return $this->jwt->validateToken($this, null);
    }
    
    public function verify($signer, $key) {
        return $this->jwt->verifyToken($this);
    }
    
    public function __toString() {
        return (string)$this->token;
    }
    
    // Делегирование остальных методов оригинальному Token
}
```

## Порядок выполнения

1. Обновить composer.json (версия, PHP requirement, lcobucci/clock)
2. Создать TokenAdapter.php (обертка для Token)
3. Переработать JwtValidationData.php (wrapper для обратной совместимости)
4. Обновить Jwt.php (внедрить Configuration, сохранить публичный API)
5. Обновить тесты (проверить, что все работает с новым API)
6. Запустить composer update
7. Запустить тесты и исправить ошибки

## Важные примечания

- **Обратная совместимость**: Все публичные методы сохраняют те же сигнатуры
- **Token API**: Обертка TokenAdapter обеспечивает совместимость старых методов
- **Внутренние изменения**: Configuration и Constraints используются только внутри классов
- **Пользователи**: Не должны изменять свой код при обновлении расширения