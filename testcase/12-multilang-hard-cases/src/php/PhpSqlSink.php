<?php
function handle(PDO $pdo) {
    $name = $_GET['name'];
    $pdo->query("SELECT * FROM t WHERE n = '" . $name . "'");
}
