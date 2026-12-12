<?php

class PhpFlatInner
{
    public $value = '';
}

class PhpFlatOuter
{
    public $inner;

    public function __construct()
    {
        $this->inner = new PhpFlatInner();
    }
}

function php_nested_member_clean()
{
    $holder = new PhpFlatOuter();
    $holder->inner->value = 'a constant headline';
    error_log($holder->inner->value);
}
