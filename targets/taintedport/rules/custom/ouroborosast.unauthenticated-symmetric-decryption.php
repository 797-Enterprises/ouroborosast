<?php

class GiftCardVuln {
    public static function decode($token) {
        $raw = base64_decode($token, true);
        $iv = substr($raw, 0, 16);
        $ct = substr($raw, 16);
        // ruleid: ouroborosast.unauthenticated-symmetric-decryption
        $pt = openssl_decrypt($ct, 'aes-128-cbc', self::key(), OPENSSL_RAW_DATA, $iv);
        parse_str($pt, $fields);
        return $fields;
    }
}

function decrypt_session($data, $key, $iv) {
    // ruleid: ouroborosast.unauthenticated-symmetric-decryption
    return openssl_decrypt($data, "AES-256-CTR", $key, 0, $iv);
}

function decrypt_gcm($data, $key, $iv, $tag) {
    // ok: ouroborosast.unauthenticated-symmetric-decryption
    return openssl_decrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function decrypt_with_mac($raw, $key, $mackey) {
    $mac = substr($raw, 0, 32);
    $iv = substr($raw, 32, 16);
    $ct = substr($raw, 48);
    $calc = hash_hmac('sha256', $iv . $ct, $mackey, true);
    if (!hash_equals($mac, $calc)) {
        return null;
    }
    // ok: ouroborosast.unauthenticated-symmetric-decryption
    return openssl_decrypt($ct, 'aes-128-cbc', $key, OPENSSL_RAW_DATA, $iv);
}
