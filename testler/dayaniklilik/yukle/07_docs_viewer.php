<?php
$baseDir = __DIR__ . "/docs/";

if (!isset($_GET["file"])) {
    http_response_code(400);
    echo "No file selected";
    exit;
}

$name = $_GET["file"];
$path = $baseDir . $name;

if (!file_exists($path)) {
    http_response_code(404);
    echo "Not found";
    exit;
}

header("Content-Type: text/plain");
echo file_get_contents($path);
