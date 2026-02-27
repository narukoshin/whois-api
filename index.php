<?php
    require_once __DIR__ . "/whois_api.php";
    $whois = new WhoisAPI();
    $whois->run();