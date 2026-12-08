
#!/bin/bash

passed=0
failed=0

# Отдельная директория для тестирования
TEST_DIR=$(mktemp -d examples/test-XXXXXX) || exit 1

# Проверка результата выполнения команды
check_cli() {

    local name="$1"
    local expected="$2"
    shift 2

    local output
    local actual

    output=$(java -cp out Main "$@" 2>&1)
    actual=$?

    if [ "$actual" -eq "$expected" ]; then
        echo "[PASS] $name"
        passed=$((passed + 1))
    else
        echo "[FAIL] $name"
        failed=$((failed + 1))
    fi

    echo "Expected exit code: $expected"
    echo "Actual exit code:   $actual"

    echo "$output" | grep -E \
        'Signature status:|Error:|successfully'

    echo
}

# Проверка наличия PDF и PNG
if [ ! -f examples/sample.pdf ] ||
   [ ! -f examples/sample.png ]; then

    echo "Add sample.pdf and sample.png to examples/"
    exit 1
fi

# Создание тестовых файлов
printf 'ElGamal signature test\n' \
    > "$TEST_DIR/text.txt"

printf 'Проверка электронной подписи\n' \
    > "$TEST_DIR/russian.txt"

touch "$TEST_DIR/empty.txt"

printf '\000\001\002\177\200\377' \
    > "$TEST_DIR/binary.bin"

cp examples/sample.pdf "$TEST_DIR/sample.pdf"
cp examples/sample.png "$TEST_DIR/sample.png"

echo "=== FILE INTERFACE TESTS ==="
echo

# Генерация тестовой ключевой пары
check_cli "Key generation" 0 \
    keygen 128 \
    "$TEST_DIR/public.key" \
    "$TEST_DIR/private.key"

# Подписание и проверка различных файлов
for file in text.txt russian.txt empty.txt \
            binary.bin sample.pdf sample.png
do

    check_cli "Signing $file" 0 \
        sign \
        "$TEST_DIR/$file" \
        "$TEST_DIR/private.key" \
        "$TEST_DIR/$file.sig"

    check_cli "Verification of $file" 0 \
        verify \
        "$TEST_DIR/$file" \
        "$TEST_DIR/public.key" \
        "$TEST_DIR/$file.sig"

done

# Изменение подписанного сообщения
cp "$TEST_DIR/text.txt" "$TEST_DIR/modified.txt"

printf 'Modified data\n' >> "$TEST_DIR/modified.txt"

check_cli "Modified file rejected" 1 \
    verify \
    "$TEST_DIR/modified.txt" \
    "$TEST_DIR/public.key" \
    "$TEST_DIR/text.txt.sig"

# Некорректный формат подписи
printf 'r=zz\ns=1\n' > "$TEST_DIR/malformed.sig"

check_cli "Malformed signature rejected" 2 \
    verify \
    "$TEST_DIR/text.txt" \
    "$TEST_DIR/public.key" \
    "$TEST_DIR/malformed.sig"

# Недопустимый компонент подписи
printf 'r=0\ns=1\n' > "$TEST_DIR/invalid.sig"

check_cli "Invalid signature component rejected" 1 \
    verify \
    "$TEST_DIR/text.txt" \
    "$TEST_DIR/public.key" \
    "$TEST_DIR/invalid.sig"

# Некорректный формат открытого ключа
printf 'p=zz\ng=2\ny=3\n' > "$TEST_DIR/invalid.key"

check_cli "Malformed public key rejected" 2 \
    verify \
    "$TEST_DIR/text.txt" \
    "$TEST_DIR/invalid.key" \
    "$TEST_DIR/text.txt.sig"

# Проверка защиты от перезаписи
check_cli "Existing signature protected" 2 \
    sign \
    "$TEST_DIR/text.txt" \
    "$TEST_DIR/private.key" \
    "$TEST_DIR/text.txt.sig"

# Несуществующий файл
check_cli "Missing file rejected" 2 \
    sign \
    "$TEST_DIR/missing.txt" \
    "$TEST_DIR/private.key" \
    "$TEST_DIR/missing.sig"

# Некорректное количество аргументов
check_cli "Invalid argument count rejected" 2 \
    sign

# Неизвестная команда
check_cli "Unknown command rejected" 2 \
    unknown

# Итоговые результаты
echo "=============================="
echo "Passed: $passed"
echo "Failed: $failed"
echo "Total:  $((passed + failed))"
echo "Test directory: $TEST_DIR"

if [ "$failed" -eq 0 ]; then
    echo "ALL FILE TESTS PASSED"
    exit 0
else
    exit 1
fi
