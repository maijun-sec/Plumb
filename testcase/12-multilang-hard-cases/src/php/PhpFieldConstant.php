<?php
class Notice {
    private $payload;

    public function setPayload() {
        $this->payload = 'safe';
    }

    public function emitNotice() {
        echo $this->payload;
    }
}
