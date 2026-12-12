<?php
class PhpTainted {
    private $payload;

    public function phpStoreValue() {
        $this->payload = $_GET['name'];
    }
}

class PhpUntouched {
    private $payload;

    public function phpShowValue() {
        echo $this->payload;
    }
}
