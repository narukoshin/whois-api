<?php
    class WhoisAPI {
        private $ip;
        /**
         * Constructor for WhoisAPI class.
         *
         * Retrieves the IP address from the $_GET array and assigns it to the class property.
         *
         * @return void
         */
        public function __construct() {
            $this->ip = $_GET['ip'] ?? false;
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
            header('Content-Type: application/json');

            if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
                echo json_encode(['error' => 'Invalid request method']);
                return;
            }

            if (!$this->ip) {
                echo json_encode(['error' => 'No IP address provided']);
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
            // check if required fields are not empty 
            $required = [
                "abuse_email",
                "owner",
            ];
            $output = shell_exec("/bin/bash whois_api_helper.sh " . escapeshellarg($ip));

            if (empty($output)) {
                $output = json_encode(['error' => 'No whois data found for IP ' . $ip]);
            }

            // request abuse email from ripe ncc api if not found in whois data
            $data = json_decode($output, true);
            $abuse_email = $data["abuse_email"] ?? "";
            if (empty($abuse_email)) {
                $data["abuse_email"] = $this->request_abuse_email($ip);
                $output = json_encode($data);
            }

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
            // https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=
            $url = "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=" . urlencode($ip);
            $response = file_get_contents($url);
            if ($response === false) {
                return null;
            }
            $data = json_decode($response, true);
            $abuse_contacts = $data['data']['abuse_contacts'] ?? [];
            if (empty($abuse_contacts)) {
                return null;
            }
            // checking if there are more than 1 email
            if (count($abuse_contacts) > 1) {
                // if there is any email that starts with abuse, return that email
                // otherwise return any
                foreach ($abuse_contacts as $contact) {
                    if (stripos($contact, 'abuse_email') === 0) {
                        return $contact;
                    }
                }
            } else {
                return $abuse_contacts[0];
            }
        }
    }