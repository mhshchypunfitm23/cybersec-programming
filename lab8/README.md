# ЛР №8. Аналіз та виявлення вразливостей у коді

## 1. Опис проєкту та інструкція з компіляції
Проєкт реалізовано мовою C (`src/vuln_app.c` — початкова версія з вразливостями; `src/fixed_app.c` — захищена версія).
```bash
gcc -g -O0 -Wall src/fixed_app.c -o fixed_app
cppcheck --enable=all --inconclusive src/fixed_app.c
valgrind --leak-check=full ./fixed_app
```

## 2. Виявлені вразливості та їх усунення
1. **Stack Buffer Overflow (`CWE-121`, Критичний):** небезпечне копіювання `strcpy()` у `process_username()` призводило до перезапису адреси повернення та падіння програми з `SIGSEGV`. Усунено заміною на `snprintf(buffer, sizeof(buffer), "%s", input)`.
2. **Format String Vulnerability (`CWE-134`, Високий):** прямий виклик `printf(msg)` у `log_message()`. Усунено використанням фіксованого специфікатора формату `printf("%s\n", msg)`.
3. **Use-After-Free (`CWE-416`, Критичний):** читання пам'яті після `free(ptr)`. Усунено зміною порядку дій та зануленням вказівника (`ptr = NULL`).
4. **Memory Leak (`CWE-401`, Середній):** витік динамічної пам'яті. Усунено додаванням своєчасного виклику `free()`.

## 3. Порівняльний огляд результатів (До vs Після)
* **Cppcheck:** кількість попереджень безпеки знижено до `0`.
* **Valgrind:** аварійне завершення (`SIGSEGV`) та помилки доступу до пам'яті усунено (`ERROR SUMMARY: 0 errors from 0 contexts`, `All heap blocks were freed`).
