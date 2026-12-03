#!/usr/bin/env bats

setup() {
    install="$BATS_TEST_TMPDIR/install"
    mkdir -p "$install/lib" "$BATS_TEST_TMPDIR/root" "$BATS_TEST_TMPDIR/elsewhere"
    cp "$BATS_TEST_DIRNAME/../sentinel" "$install/"
    cp "$BATS_TEST_DIRNAME/../lib/"*.py "$install/lib/"
    sentinel="$install/sentinel"
    state="$BATS_TEST_TMPDIR/runtime/state"
    unset SENTINEL_CONFIG
    cd "$BATS_TEST_TMPDIR/elsewhere"
}

@test "help lists operator commands" {
    run "$sentinel" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"watch"* ]]
    [[ "$output" == *"incidents"* ]]
}

@test "doctor emits observe mode diagnostics" {
    run "$sentinel" doctor
    [ "$status" -eq 0 ]
    [[ "$output" == *'"mode":"observe"'* ]]
}

@test "doctor preflight reports interpreters and requires a watcher tool" {
    run "$sentinel" doctor --check
    [ "$status" -eq 0 ]
    [[ "$output" == *'"python_executable":"/usr/bin/python3"'* ]]
    [[ "$output" == *'"watch_preflight":{"errors":[],"ok":true}'* ]]

    mkdir "$BATS_TEST_TMPDIR/empty-path"
    run env PATH="$BATS_TEST_TMPDIR/empty-path" "$sentinel" doctor --check
    [ "$status" -eq 1 ]
    [[ "$output" == *'install inotify-tools'* ]]
}

@test "lab status reports namespace handles" {
    run "$sentinel" lab status
    [ "$status" -eq 0 ]
    [[ "$output" == *"sentinel-attacker"* ]]
    [[ "$output" == *"sentinel-victim"* ]]
}

@test "unknown commands fail" {
    run "$sentinel" nonexistent
    [ "$status" -ne 0 ]
}

@test "launcher uses the system Python and ignores Python environment overrides" {
    mkdir "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/bash\nexit 77\n' > "$BATS_TEST_TMPDIR/bin/python3"
    chmod +x "$BATS_TEST_TMPDIR/bin/python3"
    run env PATH="$BATS_TEST_TMPDIR/bin:$PATH" PYTHONHOME=/unavailable "$sentinel" doctor
    [ "$status" -eq 0 ]
    [[ "$output" == *'"mode":"observe"'* ]]
}

write_config() {
    printf '{"root":"%s","state":"%s"}\n' "$BATS_TEST_TMPDIR/root" "$state" > "$1"
}

@test "missing default config reports unconfigured and explicit missing config fails" {
    run "$sentinel" status
    [ "$status" -eq 0 ]
    [[ "$output" == *'"status":"not configured"'* ]]
    run "$sentinel" --config sentinel.json status
    [ "$status" -eq 1 ]
    [[ "$output" == *"configuration file does not exist: $install/sentinel.json"* ]]
}

@test "invalid config JSON fails for both status and doctor" {
    printf '{\n' > "$install/sentinel.json"
    for command in status doctor; do
        run "$sentinel" "$command"
        [ "$status" -eq 1 ]
        [[ "$output" == *"Expecting property name"* ]]
    done
}

@test "uninitialized state reports its status without creating state or verifying evidence" {
    write_config "$install/sentinel.json"
    run "$sentinel" status
    [ "$status" -eq 0 ]
    [[ "$output" == *'"status":"not initialized"'* ]]
    for command in incidents verify; do
        run "$sentinel" "$command"
        [ "$status" -eq 1 ]
        [[ "$output" == *"state is not initialized"* ]]
    done
    [ ! -e "$state" ]
    mkdir -p "$state"
    run "$sentinel" status
    [ "$status" -eq 0 ]
    [[ "$output" == *'"status":"not initialized"'* ]]
    [ ! -e "$state/watch.lock" ]
}

@test "default config and relative overrides work from another directory" {
    write_config "$install/sentinel.json"
    printf '{\n' > sentinel.json
    run "$sentinel" init
    [ "$status" -eq 0 ]
    [ "$(stat -c '%a' "$state")" = 700 ]
    run "$sentinel" status
    [ "$status" -eq 0 ]
    [[ "$output" == *'"watching":false'* ]]
    [[ "$output" == *'"canary_intact":true'* ]]
    mv "$install/sentinel.json" "$install/custom.json"
    run env SENTINEL_CONFIG=custom.json "$sentinel" incidents
    [ "$status" -eq 0 ]
    [ "$output" = '[]' ]
    run env SENTINEL_CONFIG=missing.json "$sentinel" --config custom.json verify
    [ "$status" -eq 0 ]
    [[ "$output" == *'"verified":true'* ]]
}

@test "invalid baseline JSON fails instead of reporting uninitialized" {
    write_config "$install/sentinel.json"
    mkdir -p "$state"
    printf '{\n' > "$state/baseline.json"
    run "$sentinel" status
    [ "$status" -eq 1 ]
    [[ "$output" == *"Expecting property name"* ]]
}
