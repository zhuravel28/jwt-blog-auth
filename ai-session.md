# AI-session

## Використані AI-інструменти

Під час виконання практичної роботи було використано ChatGPT для проєктування структури JWT auth API, генерації middleware, аналізу безпеки та підготовки документації.

## Prompt 1

**Запит:**  
Створи структуру Node.js/Express проєкту для системи автентифікації з JWT для блог-платформи.

**Відповідь AI:**  
AI запропонував структуру з папкою `src`, файлом `server.js`, JSON-файлом для збереження користувачів і refresh token-ів, а також файлами `README.md` та `ai-session.md`.

## Prompt 2

**Запит:**  
Реалізуй register і login з bcrypt-хешуванням паролів, access token на 15 хвилин і refresh token на 7 днів.

**Відповідь AI:**  
AI згенерував endpoint-и `/auth/register` та `/auth/login`, додав bcrypt для хешування пароля і jsonwebtoken для створення access/refresh token-ів.

## Prompt 3

**Запит:**  
Додай middleware для Bearer token, endpoint `/auth/me`, refresh token і logout з інвалідацією refresh token у базі.

**Відповідь AI:**  
AI запропонував middleware для перевірки Authorization header, реалізував `/auth/me`, `/auth/refresh` і `/auth/logout`.

## Prompt 4

**Запит:**  
Додай rate limiting для login і валідацію email та password.

**Відповідь AI:**  
AI додав `express-rate-limit` для endpoint-а `/auth/login`, перевірку формату email і перевірку пароля на мінімум 8 символів, одну велику літеру, одну малу літеру та одну цифру.

## Prompt 5

**Запит:**  
Реалізуй ролі author, reader, admin, оновлення профілю, зміну пароля і admin endpoint для списку користувачів.

**Відповідь AI:**  
AI додав ролі користувачів, endpoint `/auth/profile`, `/auth/change-password` і `/admin/users`, який доступний тільки користувачам з роллю `admin`.

## Security review

Після аналізу безпеки були визначені такі важливі моменти:

1. Паролі не зберігаються у відкритому вигляді, а хешуються через bcrypt.
2. Access token має короткий час життя — 15 хвилин.
3. Refresh token зберігається у базі й може бути інвалідований через logout.
4. Для login використовується rate limiting.
5. Захищені endpoint-и використовують Bearer token middleware.
6. Пароль проходить базову перевірку складності.
7. Дані користувача повертаються без `passwordHash`.

## Моя оцінка

Рекомендації AI були корисними для побудови базової системи автентифікації. Я перевірив роботу endpoint-ів через PowerShell-запити. Для навчального проєкту JSON-файл як база даних підходить, але в реальному застосунку краще використовувати PostgreSQL або іншу повноцінну базу даних.