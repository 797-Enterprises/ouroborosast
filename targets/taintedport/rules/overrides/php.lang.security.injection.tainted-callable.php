<?php

$foo = [2, 1, 3];

// ok: tainted-callable
var_dump(usort($foo, 'strcmp'));

// ok: tainted-callable
var_dump(usort($_GET['array'], 'strcmp'));

// ruleid: tainted-callable
var_dump(usort($foo, $_GET['sortfunc']));

function allowlist_ok($wines) {
    $format = isset($_GET['format']) ? $_GET['format'] : 'json';
    $formatters = ['json' => 'reportAsJson', 'csv' => 'reportAsCsv', 'txt' => 'reportAsText'];
    $formatter = isset($formatters[$format]) ? $formatters[$format] : 'reportAsJson';
    // ok: tainted-callable
    return call_user_func([$this, $formatter], $wines);
}

function allowlist_direct_ok() {
    $map = ['a' => 'fnA', 'b' => 'fnB'];
    // ok: tainted-callable
    return call_user_func($map[$_POST['k']]);
}

function tainted_value_in_literal() {
    $h = ['cb' => $_GET['fn']];
    // ruleid: tainted-callable
    call_user_func($h['cb']);
}

function empty_literal_then_append() {
    $h = [];
    $h[] = $_POST['fn'];
    // ruleid: tainted-callable
    call_user_func($h[0]);
}

function write_after_literal() {
    $h = ['a' => 'fnA'];
    $h['a'] = $_GET['fn'];
    // ruleid: tainted-callable
    call_user_func($h['a']);
}

function reassigned() {
    $h = ['a' => 'fnA'];
    $h = $_GET;
    // ruleid: tainted-callable
    call_user_func($h['a']);
}

function direct_superglobal() {
    // ruleid: tainted-callable
    call_user_func($_REQUEST['fn']);
}
