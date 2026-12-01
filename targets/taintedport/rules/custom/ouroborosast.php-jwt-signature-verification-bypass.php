<?php

class JWT {
    public static function decodeNone($token) {
        list($header, $payload, $signature) = explode('.', $token);
        $headerData = json_decode(base64_decode($header), true);
        $alg = isset($headerData['alg']) ? strtolower($headerData['alg']) : '';

        // ruleid: ouroborosast.php-jwt-signature-verification-bypass
        if ($alg === 'none') {
            $data = json_decode(base64_decode($payload), true);
            return $data;
        }
        return null;
    }

    public static function decodeNoneMixedCase($token) {
        $headerData = json_decode(base64_decode(explode('.', $token)[0]), true);
        $payload = json_decode(base64_decode(explode('.', $token)[1]), true);
        // ruleid: ouroborosast.php-jwt-signature-verification-bypass
        if (strtolower($headerData['alg']) == 'None') {
            return $payload;
        }
        return null;
    }

    public static function decodeLogOnly($header, $payload, $signature, $key) {
        $validSignature = base64_encode(hash_hmac('sha256', "$header.$payload", $key, true));

        // ruleid: ouroborosast.php-jwt-signature-verification-bypass
        if ($signature !== $validSignature) {
            error_log("JWT signature mismatch for token");
        }
        return json_decode(base64_decode($payload), true);
    }

    public static function decodeLogOnlyHashEquals($sig, $expected, $payload) {
        // ruleid: ouroborosast.php-jwt-signature-verification-bypass
        if (!hash_equals($expected, $sig)) {
            error_log("bad signature");
        }
        return $payload;
    }

    public static function safeNone($alg, $data) {
        // ok: ouroborosast.php-jwt-signature-verification-bypass
        if ($alg === 'none') {
            return null;
        }
        return $data;
    }

    public static function safeMismatch($header, $payload, $signature, $key) {
        $validSignature = base64_encode(hash_hmac('sha256', "$header.$payload", $key, true));

        // ok: ouroborosast.php-jwt-signature-verification-bypass
        if (!hash_equals($validSignature, $signature)) {
            error_log("JWT signature mismatch for token");
            return null;
        }
        return json_decode(base64_decode($payload), true);
    }

    public static function safeMismatchThrow($signature, $validSignature) {
        // ok: ouroborosast.php-jwt-signature-verification-bypass
        if ($signature !== $validSignature) {
            throw new Exception("invalid signature");
        }
    }

    public static function unrelatedNone($display, $default) {
        // ok: ouroborosast.php-jwt-signature-verification-bypass
        if ($display === 'none') {
            return $default;
        }
        // ok: ouroborosast.php-jwt-signature-verification-bypass
        if ($a !== $b) {
            error_log("values differ");
        }
        return '';
    }
}
