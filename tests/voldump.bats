#!/usr/bin/env bats
#
# Pruebas de VolDump:  bats tests/
#
# No necesitan un volcado de memoria real. Las de Volatility 3 se omiten si no está
# instalado; se puede indicar cuál usar con VOLDUMP_VOL3=/ruta/a/vol

setup() {
    VOLDUMP="$BATS_TEST_DIRNAME/../VolDump.sh"
    VOL3="${VOLDUMP_VOL3:-$(command -v vol || true)}"
    cd "$BATS_TEST_TMPDIR"
    export VOLDUMP_HOME="$BATS_TEST_TMPDIR/home" NO_COLOR=1
}

@test "--version y --help funcionan" {
    run bash "$VOLDUMP" --version
    [ "$status" -eq 0 ]
    [[ "$output" == "VolDump "* ]]
    run bash "$VOLDUMP" --help
    [ "$status" -eq 0 ]
}

@test "cada línea del catálogo tiene sus cinco campos y un identificador único por sistema" {
    catalogo="$(sed -n "/^readonly CATALOGO='/,/^'/p" "$VOLDUMP" | grep '|')"
    [ -z "$(awk -F'|' 'NF != 5 || $1 == "" || $2 == "" || $3 == "" || $4 == "" || $5 == ""' <<<"$catalogo")" ]
    [ -z "$(cut -d'|' -f1,2 <<<"$catalogo" | sort | uniq -d)" ]
}

@test "rechaza opciones, motores, categorías y números no válidos con código 2" {
    for opciones in "--nada" "-e vol9" "-r xml" "--os amiga" "-j 0" "-t mucho" "-c procesos,inventada" "-f a --live"; do
        # shellcheck disable=SC2086
        run bash "$VOLDUMP" $opciones
        [ "$status" -eq 2 ] || { echo "$opciones -> $status"; return 1; }
    done
}

@test "un volcado que no existe o está vacío se rechaza antes de instalar nada" {
    run bash "$VOLDUMP" -f noexiste.raw -y
    [ "$status" -eq 1 ]
    [[ "$output" == *"no existe"* ]]
    : > vacio.raw
    run bash "$VOLDUMP" -f vacio.raw -y
    [ "$status" -eq 1 ]
    [[ "$output" == *"vacío"* ]]
    [ ! -e "$VOLDUMP_HOME" ]
}

@test "todos los plugins del catálogo existen en Volatility 3" {
    [ -x "$VOL3" ] || skip "Volatility 3 no está instalado"
    "$VOL3" --help 2>/dev/null | tr 'A-Z' 'a-z' > plugins.txt
    sed -n "/^readonly CATALOGO='/,/^'/p" "$VOLDUMP" | grep '|' | cut -d'|' -f4 | grep -vx -- '-' > catalogo.txt
    while IFS= read -r alternativas; do
        encontrado=""
        IFS=',' read -r -a nombres <<<"${alternativas%% *}"
        for nombre in "${nombres[@]}"; do
            grep -qF -- " ${nombre,,}" plugins.txt && encontrado=1
        done
        [ -n "$encontrado" ] || { echo "No existe: $alternativas"; return 1; }
    done < catalogo.txt
}

@test "con un volcado que no es de memoria termina ordenadamente y guarda el informe" {
    [ -x "$VOL3" ] || skip "Volatility 3 no está instalado"
    head -c 1048576 /dev/urandom > basura.raw
    run bash "$VOLDUMP" -f basura.raw --vol3 "$VOL3" -e vol3 --os windows -c general --offline --no-install -y -o salida
    [ "$status" -eq 3 ]
    [ -s salida/resumen.txt ]
    [ -s salida/reporte.md ]
    grep -q "$(sha256sum basura.raw | cut -d' ' -f1)" salida/hashes.sha256
}
