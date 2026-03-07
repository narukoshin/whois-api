<?php
    class WhoisAPI {
        private $ip;
        /**
         * Username for HTTP basic authentication.
         *
         * @var string
         */
        private $authUser;

        /**
         * Password hash for HTTP basic authentication.
         * 
         * @var string
         */
        private $authHash;

        /**
         * Path to the cache file.
         *
         * @var string
         */
        private $cachePath;

        /**
         * Path to the log file for authentication failures.
         *
         * @var string
         */
        private $logPath;

        /**
         * Loads environment variables from a .env file.
         *
         * Looks for a .env file in the same directory as this script.
         * If the file exists and is readable, it will be parsed and
         * the variables it defines will be set in the $_ENV superglobal
         * and also made available to getenv() as well.
         *
         * The format of the file is key=value, with optional surrounding
         * quotes. Lines starting with # are ignored, as are empty lines.
         *
         * @return array an associative array of the variables found in the file
         */
        private function loadEnvFile() {
            $path = __DIR__ . '/.env';
            $pairs = [];
            if (!file_exists($path) || !is_readable($path)) {
                return $pairs;
            }
            $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#') {
                    continue;
                }
                if (strpos($line, '=') === false) {
                    continue;
                }
                list($k, $v) = explode('=', $line, 2);
                $k = trim($k);
                $v = trim($v);
                // strip optional surrounding quotes
                if (strlen($v) >= 2 && (($v[0] === '"' && substr($v,-1) === '"') || ($v[0] === "'" && substr($v,-1) === "'"))) {
                    $v = substr($v, 1, -1);
                }
                if ($k !== '') {
                    $pairs[$k] = $v;
                    if (!isset($_ENV[$k])) {
                        $_ENV[$k] = $v;
                    }
                    // make available to getenv() as well
                    putenv("$k=$v");
                }
            }
            return $pairs;
        }
        
        /**
         * Constructor for the whois API.
         *
         * Loads .env variables if present, and sets up the object with the
         * following variables:
         *
         * - authUser: the username for authentication
         * - authHash: the hash for authentication
         * - cachePath: the path to the cache file
         * - logPath: the path to the log file
         *
         * @return void
         */
        public function __construct() {
            $this->ip = $_GET["ip"] ?? false;

            // load .env variables if present so getenv()/\$_ENV will work
            $this->loadEnvFile();

            $this->authUser  = getenv('WHOIS_AUTH_USER') ?: false;
            $this->authHash  = getenv('WHOIS_AUTH_HASH') ?: false;
            $this->cachePath = getenv('WHOIS_CACHE_PATH') ?: __DIR__ . "/whois_cache.json";
            $this->logPath   = getenv('WHOIS_LOG_PATH')   ?: __DIR__ . "/auth_fail.log";
        }
        /**
         * Runs the whois API and returns the result in JSON format.
         *
         * Checks if an IP address is provided and if not, returns an error message.
         * If an IP address is provided, it calls the get_whois method to retrieve the whois data.
         * The result is then echoed in JSON format.
         *
         * @return void
         */
        public function run() {
            header("Content-Type: application/json");

            // require valid credentials before proceeding
            if (!$this->requireAuth()) {
                return;
            }

            if ($_SERVER["REQUEST_METHOD"] !== "GET") {
                echo json_encode(["error" => "Invalid request method"]);
                return;
            }

            if (!$this->ip) {
                echo json_encode(["error" => "No IP address provided"]);
                return;
            }
            $result = $this->get_whois($this->ip);
            echo $result;
        }
        /**
         * Runs the whois API helper script with the provided IP address and returns the output.
         *
         * The whois API helper script is a bash script that takes an IP address as an argument and returns the whois data for that IP address in JSON format.
         *
         * @param string $ip The IP address to retrieve the whois data for.
         * @return string The whois data for the provided IP address in JSON format.
         */
        private function get_whois($ip) {
            // check cache first
            $cached = $this->getFromCache($ip);
            if ($cached !== null) {
                // returned data is already JSON-encoded string
                return $cached;
            }

            $output = shell_exec("/bin/bash whois_api_helper.sh " . escapeshellarg($ip));

            if (empty($output)) {
                $output = json_encode(["error" => "No whois data found for IP " . $ip]);
            }

            // request abuse email from ripe ncc api if not found in whois data
            $data = json_decode($output, true);
            $abuse_email = $data["abuse_email"] ?? "";
            if (empty($abuse_email)) {
                $data["abuse_email"] = $this->request_abuse_email($ip);
                $output = json_encode($data);
            }

            // store successful result in cache for future calls
            $this->storeInCache($ip, $output);

            return $output;
        }
        /**
         * Retrieves the abuse email for a given IP address from the RIPE NCC Abuse Contact Finder API.
         *
         * If there are multiple abuse emails found, it will return the first one that starts with "abuse" if found, otherwise it will return any of the found emails.
         *
         * If no abuse emails are found, it will return null.
         *
         * @param string $ip The IP address to retrieve the abuse email for.
         * @return string|null The abuse email for the provided IP address or null if no email is found.
         */
        private function request_abuse_email($ip) {
            $url = "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=" . urlencode($ip);
            $response = file_get_contents($url);
            if ($response === false) {
                return null;
            }
            $data = json_decode($response, true);
            $abuse_contacts = $data["data"]["abuse_contacts"] ?? [];
            if (empty($abuse_contacts)) {
                return null;
            }
            // checking if there are more than 1 email
            if (count($abuse_contacts) > 1) {
                // if there is any email that starts with abuse, return that email
                // otherwise return any
                foreach ($abuse_contacts as $contact) {
                    if (stripos($contact, "abuse_email") === 0) {
                        return $contact;
                    }
                }
            } else {
                return $abuse_contacts[0];
            }
        }

        /**
         * Load the cache from the file specified in $this->cachePath.
         *
         * If the file does not exist, an empty array is returned.
         * If the file could not be read, an empty array is returned.
         * If the file's contents are not a valid JSON array, an empty array is returned.
         *
         * @return array The cache data loaded from the file, or an empty array if the file does not exist or could not be read or parsed
         */
        private function loadCache() {
            if (!file_exists($this->cachePath)) {
                return [];
            }
            $content = file_get_contents($this->cachePath);
            if ($content === false) {
                return [];
            }
            $decoded = json_decode($content, true);
            return is_array($decoded) ? $decoded : [];
        }

        /**
         * Save the cache to the file specified in $this->cachePath.
         *
         * Overwrites the existing file and locks it for writing to prevent
         * concurrent writes.
         *
         * @param array $cache The cache data to be written to the file
         * @return void
         */
        private function saveCache(array $cache) {
            file_put_contents($this->cachePath, json_encode($cache), LOCK_EX);
        }

        /**
         * Retrieves a cached response string for the given IP address.
         *
         * @param string $ip The IP address to retrieve the cached response for.
         * @return string|null The cached response string, or null if no cached response exists for the given IP address.
         */
        private function getFromCache($ip) {
            $cache = $this->loadCache();
            return $cache[$ip] ?? null;
        }

        /**
         * Stores a response string in the cache for the given IP address.
         *
         * Loads the existing cache data, adds the given response string to the cache data
         * and saves the updated cache data to the file specified in $this->cachePath.
         *
         * @param string $ip The IP address to store the response for.
         * @param string $output The response string to be stored in the cache.
         * @return void
         */
        private function storeInCache($ip, $output) {
            $cache = $this->loadCache();
            $cache[$ip] = $output;
            $this->saveCache($cache);
        }

        private function requireAuth() {
            // if credentials are not set in the .env file, skip authentication
            if (!$this->authUser || !$this->authHash) {
                return true;
            }
            
            $user = $_SERVER["PHP_AUTH_USER"] ?? null;
            $pass = $_SERVER["PHP_AUTH_PW"] ?? null;

            if (!$user && !$pass) {
                $headers = function_exists("getallheaders") ? getallheaders() : [];
                if (!empty($headers["Authorization"])) {
                    $auth = $headers["Authorization"];
                } elseif (!empty($headers["authorization"])) {
                    $auth = $headers["authorization"];
                } else {
                    $auth = null;
                }

                // check if the Authorization header is present and starts with "Basic"
                if ($auth && preg_match("/Basic\s+(.*)$/i", $auth, $matches)) {
                    $decoded = base64_decode($matches[1]);
                    if ($decoded !== false) {
                        [$user, $pass] = explode(":", $decoded, 2) + [null, null];
                    }
                }
            }

            // check if the provided credentials match the configured username and password hash
            if (!$user || !$pass || $user !== $this->authUser || !password_verify($pass, $this->authHash)) {
                // credentials are invalid, send 401 Unauthorized response with WWW-Authenticate header
                header("HTTP/1.1 401 Unauthorized");
                header("WWW-Authenticate: Basic realm=\"Whois API\"");
                echo json_encode(["error" => "Unauthorized"]);

                // log the failure and provide details
                $clientIp = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
                $msg = !$user || !$pass
                    ? 'missing credentials'
                    : 'invalid credentials';
                $this->logAuthFailure($clientIp, $user, $msg);

                return false;
            }
            return true;
        }

        /**
         * Logs an authentication failure to the file specified in $this->logPath.
         *
         * The log entry will contain the current date and time, the client's IP address, the username
         * provided (if any), and the error message.
         *
         * @param string $ip The client's IP address.
         * @param string $user The username provided (if any).
         * @param string $error The error message.
         * @return void
         */
        private function logAuthFailure($ip, $user, $error) {
            $line = sprintf("%s - %s - user='%s' - %s\n",
                date('c'),
                $ip,
                $user !== null ? $user : '',
                $error
            );
            // we don't care if this fails, just try to append
            @file_put_contents(__DIR__ . '/auth_fail.log', $line, FILE_APPEND | LOCK_EX);
        }
    }