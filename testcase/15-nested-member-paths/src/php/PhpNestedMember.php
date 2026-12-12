<?php

class PhpNestedInner
{
    public $value = '';
}

class PhpNestedOuter
{
    public $inner;

    public function __construct()
    {
        $this->inner = new PhpNestedInner();
    }
}

function php_nested_member()
{
    $holder = new PhpNestedOuter();
    $holder->inner->value = getenv('HEADLINE');
    error_log($holder->inner->value);
}
