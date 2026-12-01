<?php
// Driver for php.cve-2017-12933 finish_nested_data cases.
// Usage: php unserial_fnd_driver.php <file-with-serialized-bytes>
// Reads the serialized payload from the file named in argv[1], unserializes it
// and prints one line beginning with "R=" that the runner classifies.
// A warning raised by unserialize is captured (not printed to stderr) so the
// classification depends on the return value, not on warning text.
$path = $argv[1];
$s = file_get_contents($path);
$warn = '';
set_error_handler(function ($no, $msg) use (&$warn) { $warn = $msg; return true; });
$r = unserialize($s);
restore_error_handler();
if ($r === false) {
    echo "R=false";
} else {
    echo "R=value:" . gettype($r);
}
if ($warn !== '') {
    // keep the offset text so the gold/upstream offset difference is visible
    echo " WARN={" . $warn . "}";
}
echo "\n";
