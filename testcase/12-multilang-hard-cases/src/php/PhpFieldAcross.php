<?php
class Report {
    private $payload;

    public function setPayload() {
        $this->payload = $_GET['name'];
    }

    public function emitNotice() {
        echo $this->payload;
    }
}

function handle() {
    $r = new Report();
    $r->setPayload();
    $r->emitNotice();
}
