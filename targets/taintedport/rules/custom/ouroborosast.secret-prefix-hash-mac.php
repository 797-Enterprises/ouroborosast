<?php

class TrackingLink {
    private static function secret() {
        return getenv('TRACKING_LINK_SECRET');
    }

    public static function signBad1($data) {
        // ruleid: ouroborosast.secret-prefix-hash-mac
        return hash('sha256', self::secret() . $data);
    }

    public function signBad2($payload, $ts) {
        // ruleid: ouroborosast.secret-prefix-hash-mac
        return hash('sha256', $this->secret . $payload . $ts);
    }

    public function signBad3($data) {
        // ruleid: ouroborosast.secret-prefix-hash-mac
        return md5($this->appSecret . $data);
    }

    public function signBad4($data) {
        $secret = getenv('SIGNING_SECRET');
        // ruleid: ouroborosast.secret-prefix-hash-mac
        return sha1($secret . '|' . $data);
    }

    public static function signOk1($data) {
        // ok: ouroborosast.secret-prefix-hash-mac
        return hash_hmac('sha256', $data, self::secret());
    }

    public function cacheOk($cacheKey, $args) {
        // ok: ouroborosast.secret-prefix-hash-mac
        return md5($cacheKey . serialize($args));
    }

    public function loopOk($arr) {
        $out = [];
        foreach ($arr as $key => $value) {
            // ok: ouroborosast.secret-prefix-hash-mac
            $out[] = sha1($key . $value);
        }
        return $out;
    }

    public function saltOk($salt, $password) {
        // ok: ouroborosast.secret-prefix-hash-mac
        return md5($salt . $password);
    }

    public function suffixOk($data, $secret) {
        // ok: ouroborosast.secret-prefix-hash-mac
        return hash('sha256', $data . $secret);
    }

    public function sha3Ok($data) {
        // ok: ouroborosast.secret-prefix-hash-mac
        return hash('sha3-256', $this->secret . $data);
    }
}
