<?php
/**
 * Truenth strategy for Opauth
 * based on https://developers.google.com/accounts/docs/OAuth2
 *
 * More information on Opauth: http://opauth.org
 *
 * @copyright    Copyright © 2015 University of Washington
 * @package      Opauth.TruenthStrategy
 * @license      MIT License
 */

/**
 * Truenth strategy for Opauth
 * based on https://developers.google.com/accounts/docs/OAuth2
 *
 * @package         Opauth.Truenth
 */
App::uses('HttpSocket', 'Network/Http');
App::uses('DatabaseSessionPlusUserId', 'Datasource/Session');

class TruenthStrategy extends OpauthStrategy
{
    /**
     * Compulsory config keys, listed as unassociative arrays
     */
    public ?array $expects = ['authorize_url', 'access_token_url',
            'base_url', 'client_id', 'client_secret'];

    /**
     * Optional config keys, without predefining any default values.
     */
    public array $optionals = ['redirect_uri', 'scope', 'state', 'access_type', 'approval_prompt'];

    /**
     * Optional config keys with respective default values, listed as associative arrays
     * eg. array('scope' => 'email');
     */
    public ?array $defaults = [
        'redirect_uri' => '{complete_url_to_strategy}oauth2callback',
        'scope' => 'email'
    ];

    public bool $hasRefresh = true;

    /**
     * Auth request
     */
    public function request(): void
    {
        $url = $this->strategy['authorize_url'];
        $params = [
            'client_id' => $this->strategy['client_id'],
            'redirect_uri' => $this->strategy['redirect_uri'],
            //'next' => Router::url("/", true),
            'response_type' => 'code',
            'scope' => $this->strategy['scope']
        ];

        foreach ($this->optionals as $key) {
            if (!empty($this->strategy[$key])) {
                $params[$key] = $this->strategy[$key];
            }
        }

        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.request(); fresh_oauth_authorize ' .
            'authorize_host=' . self::urlHost($url) .
            ' redirect_uri=' . $this->strategy['redirect_uri'] .
            ' session_fp=' . self::sessionFingerprint()
        );

        $this->clientGet($url, $params);
    }

    /**
     * Validate signed requests from central services and return JSON data if valid
     *
     * @return array|false
     */
    public static function validate_request(string $signed_request)
    {
        [$encoded_sig, $encoded_data] = explode('.', $signed_request);

        $decoded_data = base64_decode(strtr($encoded_data, '-_', '+/'));

        $correct_decoded_sig = hash_hmac(
            'sha256',
            $encoded_data,
            Configure::read('Opauth.Strategy.Truenth.client_secret'),
            true
        );
        $correct_encoded_sig = strtr(base64_encode($correct_decoded_sig), '+/', '-_');

        if ($correct_encoded_sig !== $encoded_sig) {
            CakeLog::write(LOG_ERROR, 'Request signature invalid');
            return false;
        }
        return json_decode($decoded_data, true);
    }

    /**
     * Session key for authorization-code fingerprints (never stores raw codes).
     */
    const CODE_SEEN_SESSION_KEY = 'OAUTH_AUTH_CODE_SEEN';

    /**
     * Session key for a useful Auth.redirect stashed before fresh-OAuth recovery.
     */
    const INTENDED_REDIRECT_SESSION_KEY = 'OAUTH_INTENDED_REDIRECT';

    /**
     * Max authorization-code fingerprints retained in session.
     */
    const MAX_TRACKED_CODES = 10;

    /**
     * Internal callback, after OAuth.
     *
     * Tracks exchanged code fingerprints so a browser refresh/back on ?code=
     * does not re-POST a one-time authorization code (invalid_grant). Uses
     * ignore_errors so 4xx token responses are handled explicitly instead of
     * the blind serverPostHandler redirect.
     */
    public function oauth2callback(): void
    {
        if (empty($_GET['code'])) {
            CakeLog::write(
                LOG_DEBUG,
                __CLASS__ . '.oauth2callback(); oauth2callback_error missing code ' .
                'query_keys=' . implode(',', array_keys($_GET)) .
                ' session_fp=' . self::sessionFingerprint()
            );
            $this->errorCallback([
                'code' => 'oauth2callback_error',
                'raw' => $_GET
            ]);
            return;
        }

        $code = $_GET['code'];
        $codeFp = substr(hash('sha256', $code), 0, 16);
        $prior = $this->updateCodeSighting($codeFp, true);

        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.oauth2callback(); callback_enter ' .
            'code_fp=' . $codeFp .
            ' sighting=' . $prior['count'] .
            ' previously_exchanged=' . ($prior['exchanged'] ? '1' : '0') .
            ' referer=' . self::safeReferer() .
            ' session_fp=' . self::sessionFingerprint()
        );

        // The portal deletes the grant on first exchange; never re-POST it.
        if ($prior['exchanged']) {
            $hasToken = CakeSession::check('OPAUTH_ACCESS_TOKEN');
            CakeLog::write(
                LOG_WARNING,
                __CLASS__ . '.oauth2callback(); code_replay_ignored ' .
                'code_fp=' . $codeFp .
                ' sighting=' . $prior['count'] .
                ' reason=' . ($hasToken ? 'already_exchanged_with_token' : 'already_exchanged_without_token')
            );
            if ($hasToken) {
                $this->redirectToAppDestination();
            } else {
                $this->redirectForFreshOAuthRecovery();
            }
            return;
        }

        if ($prior['count'] > 1) {
            CakeLog::write(
                LOG_WARNING,
                __CLASS__ . '.oauth2callback(); code_replay_suspected ' .
                'code_fp=' . $codeFp .
                ' sighting=' . $prior['count'] .
                ' first_seen_at=' . $prior['first_seen_at']
            );
        }

        $url = $this->strategy['access_token_url'];
        $params = [
            'code' => $code,
            'client_id' => $this->strategy['client_id'],
            'client_secret' => $this->strategy['client_secret'],
            'redirect_uri' => $this->strategy['redirect_uri'],
            'grant_type' => 'authorization_code'
        ];

        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.oauth2callback(); token_exchange_attempt ' .
            'code_fp=' . $codeFp .
            ' token_host=' . self::urlHost($url) .
            ' redirect_uri=' . $this->strategy['redirect_uri']
        );

        $headers = null;
        // ignore_errors returns the 4xx body instead of raising a warning that
        // serverPostHandler would turn into a redirect before we can log it.
        $options = ['http' => ['ignore_errors' => true]];
        set_error_handler([$this, 'serverPostHandler'], E_WARNING);
        try {
            $response = $this->serverPost($url, $params, $options, $headers);
        } finally {
            restore_error_handler();
        }

        $httpStatus = self::httpStatusFromHeaders($headers);
        $results = json_decode($response);

        if (!empty($results->access_token)) {
            $this->updateCodeSighting($codeFp, false, true);
            CakeLog::write(
                LOG_DEBUG,
                __CLASS__ . '.oauth2callback(); token_exchange_ok ' .
                'code_fp=' . $codeFp .
                ' http_status=' . ($httpStatus !== null ? $httpStatus : 'unknown') .
                ' expires_in=' . (isset($results->expires_in) ? $results->expires_in : 'n/a') .
                ' has_refresh_token=' . (!empty($results->refresh_token) ? '1' : '0')
            );

            CakeSession::write('OPAUTH_ACCESS_TOKEN', $results->access_token);
            $userinfo = $this->userinfo($results->access_token);
            if (empty($userinfo)) {
                return;
            }

            $this->auth = [
                'uid' => $userinfo['id'],
                'info' => [],
                'credentials' => [
                    'token' => $results->access_token,
                    'expires' => date('c', time() + $results->expires_in)
                ],
                'raw' => $userinfo
            ];

            if (!empty($results->refresh_token)) {
                $this->auth['credentials']['refresh_token'] = $results->refresh_token;
            }

            // Opauth::run() persists the strategy only after callAction()
            // returns, but session transport redirects and exits inside
            // callback(), so persist it here first.
            CakeSession::write('STRATEGY_PERSISTED', serialize($this));
            $this->callback();
            return;
        }

        CakeLog::write(
            LOG_WARNING,
            __CLASS__ . '.oauth2callback(); token_exchange_fail ' .
            'code_fp=' . $codeFp .
            ' http_status=' . ($httpStatus !== null ? $httpStatus : 'unknown') .
            ' oauth_error=' . (!empty($results->error) ? $results->error : 'n/a') .
            ' oauth_error_description=' . (!empty($results->error_description)
                ? self::sanitizeErrorDescription($results->error_description)
                : 'n/a') .
            ' sighting=' . $prior['count']
        );

        // Bounce to / so AUTOLOGIN can start a fresh flow; stash deep-link first.
        if ($httpStatus !== null && $httpStatus >= 400) {
            $this->redirectForFreshOAuthRecovery();
            return;
        }

        $this->errorCallback([
            'code' => 'access_token_error',
            'message' => 'Failed when attempting to obtain access token',
            'raw' => [
                'response' => $response,
                'headers' => $headers
            ]
        ]);
    }

    /**
     * Transport-level warnings (DNS, connection refused, TLS); HTTP error
     * statuses are returned as bodies thanks to ignore_errors.
     * https://www.pivotaltracker.com/story/show/103820322
     */
    public function serverPostHandler(int $errno, string $errstr, string $errfile, int $errline): void
    {
        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.serverPostHandler(); transport_warning ' .
            'errstr=' . $errstr .
            ' redirecting_to=' . Router::url('/', true) .
            ' session_fp=' . self::sessionFingerprint()
        );
        $this->redirectForFreshOAuthRecovery();
    }

    /**
     * If $redirect is not a useful destination, replace it (and Auth.redirect)
     * with the deep-link stashed before fresh-OAuth recovery. Consumes the stash.
     *
     * @param string|null $redirect current Auth.redirect
     * @return string|null
     */
    public static function restoreIntendedRedirect($redirect)
    {
        $intended = CakeSession::read(self::INTENDED_REDIRECT_SESSION_KEY);
        if (empty($intended)) {
            return $redirect;
        }
        CakeSession::delete(self::INTENDED_REDIRECT_SESSION_KEY);

        if (!self::isUselessRedirect($redirect)) {
            return $redirect;
        }
        CakeSession::write('Auth.redirect', $intended);
        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.restoreIntendedRedirect(); restored Auth.redirect=' . $intended
        );
        return $intended;
    }

    /**
     * Referer as host + path; the query string may contain authorization codes.
     *
     * @return string
     */
    public static function safeReferer()
    {
        if (empty($_SERVER['HTTP_REFERER'])) {
            return 'none';
        }
        $parts = parse_url($_SERVER['HTTP_REFERER']);
        if ($parts === false) {
            return 'unparseable';
        }
        return (isset($parts['host']) ? $parts['host'] : '') .
            (isset($parts['path']) ? $parts['path'] : '');
    }

    /**
     * Soft recovery when an already-exchanged code is replayed but token remains.
     */
    private function redirectToAppDestination(): void
    {
        $dest = CakeSession::read('Auth.redirect');
        if (self::isUselessRedirect($dest)) {
            $stashed = CakeSession::read(self::INTENDED_REDIRECT_SESSION_KEY);
            $dest = self::isUselessRedirect($stashed) ? Router::url('/', true) : $stashed;
        }
        CakeLog::write(
            LOG_DEBUG,
            __CLASS__ . '.redirectToAppDestination(); dest=' . $dest
        );
        self::redirect($dest);
    }

    /**
     * Start a fresh OAuth flow via /, preserving a useful Auth.redirect first.
     */
    private function redirectForFreshOAuthRecovery(): void
    {
        $redirect = CakeSession::read('Auth.redirect');
        if (!self::isUselessRedirect($redirect)) {
            CakeSession::write(self::INTENDED_REDIRECT_SESSION_KEY, $redirect);
            CakeLog::write(
                LOG_DEBUG,
                __CLASS__ . '.redirectForFreshOAuthRecovery(); stashed=' . $redirect
            );
        }
        self::redirect(Router::url('/', true));
    }

    /**
     * @param mixed $redirect
     * @return bool
     */
    private static function isUselessRedirect($redirect): bool
    {
        if (empty($redirect)) {
            return true;
        }
        $path = parse_url((string)$redirect, PHP_URL_PATH);
        if (empty($path) || $path === '/') {
            return true;
        }
        return strpos($path, '/auth/') === 0 || strpos($path, '/users/login') === 0;
    }

    /**
     * Track callback sightings per code fingerprint in session.
     *
     * @param string $codeFp
     * @param bool $countSighting increment the sighting count
     * @param bool $exchanged mark the code as successfully exchanged
     * @return array{count:int,first_seen_at:string,exchanged:bool} state after update
     */
    private function updateCodeSighting(string $codeFp, bool $countSighting, bool $exchanged = false): array
    {
        $seen = CakeSession::read(self::CODE_SEEN_SESSION_KEY);
        if (!is_array($seen)) {
            $seen = [];
        }
        if (!isset($seen[$codeFp])) {
            $seen[$codeFp] = [
                'count' => 0,
                'first_seen_at' => date('c'),
                'exchanged' => false
            ];
        }
        if ($countSighting) {
            $seen[$codeFp]['count']++;
        }
        if ($exchanged) {
            $seen[$codeFp]['exchanged'] = true;
        }
        $entry = $seen[$codeFp];

        // Keep the most recently touched codes last so trimming drops the oldest.
        unset($seen[$codeFp]);
        $seen[$codeFp] = $entry;
        $seen = array_slice($seen, -self::MAX_TRACKED_CODES, null, true);
        CakeSession::write(self::CODE_SEEN_SESSION_KEY, $seen);
        return $entry;
    }

    /**
     * @param string|null $headers
     * @return int|null
     */
    private static function httpStatusFromHeaders($headers): ?int
    {
        if (is_string($headers) && preg_match('#^HTTP/\S+\s+(\d+)#m', $headers, $matches)) {
            return (int)$matches[1];
        }
        return null;
    }

    /**
     * @param string $url
     * @return string
     */
    private static function urlHost(string $url): string
    {
        $host = parse_url($url, PHP_URL_HOST);
        return $host ? $host : 'unknown';
    }

    /**
     * @return string
     */
    private static function sessionFingerprint(): string
    {
        $id = CakeSession::id();
        return empty($id) ? 'none' : substr(hash('sha256', $id), 0, 12);
    }

    /**
     * @param string $description
     * @return string
     */
    private static function sanitizeErrorDescription(string $description): string
    {
        $description = preg_replace('/\s+/', ' ', (string)$description);
        if (strlen($description) > 200) {
            $description = substr($description, 0, 200) . '…';
        }
        return $description;
    }

    /**
     * Generic CS to intervention callback. Note that you'll need to write this function name to the CS's clients table's callback_url field, eg https://p3p-dev.cirg.washington.edu/usa-self-mgmt/auth/truenth/eventcallback 
     */
    public function eventcallback(): void
    {
        $data = self::validate_request($_POST['signed_request']);

        // CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); data after json_decode:' . print_r($data, true));
        /** example
            [issued_at] => 1442959000
            [user_id] => 10015
            [event] => logout
            [algorithm] => HMAC-SHA256
        */

        CakeLog::write(LOG_DEBUG, "Received event from TrueNTH portal: {$data['event']}");

        if ($data['event'] == 'logout') {
            //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); data[event] == "logout"');
            $sessionObj = new DatabaseSessionPlusUserId();
            $deleteResult = $sessionObj->deleteByUserId($data['user_id']);
            CakeLog::write(LOG_DEBUG, "Event-triggered logout complete");
            //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . "(); just did logout, heres deleteResult: $deleteResult");
        }
        //else CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); data[event] != "logout"');

        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); done.');
    }

    /**
     * Queries Truenth API for user info
     *
     * @param string $access_token
     * @return array Parsed JSON results
     */
    protected function userinfo(string $access_token): array
    {
        $headers = null;
        $userinfo = $this->serverGet($this->strategy['base_url'] . 'me', ['access_token' => $access_token], null, $headers); // 'me' from flask; google uses this naming convention, as do others.
        if (!empty($userinfo)) {
            return $this->recursiveGetObjectVars(json_decode($userinfo));
        }

        $error = [
            'code' => 'userinfo_error',
            'message' => 'Failed when attempting to query for user information',
            'raw' => [
                'response' => $userinfo,
                'headers' => $headers
            ]
        ];

        $this->errorCallback($error);
        return [];
    }

    /**
     * Queries Truenth demographics API
     *
     * @return JSON results
    public function demographicsInfo(){
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(), just entered');

        $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');

        $userinfo = $this->serverGet($this->strategy['base_url'] . 'demographics', array('access_token' => $access_token), null, $headers);
        if (!empty($userinfo)){
            return $userinfo;
        }
        else{
            $error = array(
                'code' => 'userinfo_error',
                'message' => 'Failed when attempting to query demographics API',
                'raw' => array(
                    'response' => $userinfo,
                    'headers' => $headers
                )
            );

            $this->errorCallback($error);
        }
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(), done');
    }
     */

    /**
     * Queries Truenth demographics API
     * @param $apiName eg 'demographics' | 'patient/123/procedure'
     * @return JSON results
     */
    public function coreData($apiName): string
    {
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . "($apiName)");

        $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');

        $userinfo = $this->serverGet($this->strategy['base_url'] . $apiName, array('access_token' => $access_token), null, $headers);
        if (!empty($userinfo)){
            return $userinfo;
        }
        else{
            $error = array(
                'code' => 'userinfo_error',
                'message' => "Failed when attempting to query $apiName API",
                'raw' => array(
                    'response' => $userinfo,
                    'headers' => $headers
                )
            );

            $this->errorCallback($error);
        }
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(), done');
    }

    /**
     * Queries Truenth settings API
     * @param $settingName eg 'LR_ORIGIN'
     * @return JSON results
     */
    public function get_settings($settingName) {
        $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');
        $url = array(
            $this->strategy['base_url'],
            'settings/',
            $settingName
        );
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(...), here\'s request for serverGet: ' . print_r($url, true));
        $response = @$this->serverGet(
            implode($url),
            array('access_token' => $access_token),
            null,
            $headers
        );
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(...), here\'s response from serverGet: ' . print_r($response, true));
        return json_decode($response, true);
    }

    /**
     * @return array|false
     */
    public function get_questionniare_responses($user_id, $instrument_code = null)
    {
        $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');

        $url = array(
            $this->strategy['base_url'],
            'patient/',
            $user_id,
            '/assessment',
        );

        if ($instrument_code){
            array_push($url, '/', $instrument_code);
        }


        $response = @$this->serverGet(
            implode($url),
            array('access_token' => $access_token),
            null,
            $headers
        );

        if ($response === false){
            $error = array(
                'message' => "Error retrieving questionnaire ($instrument_code) response data for user $user_id",
                'code' => $response,
                'raw' => array(
                    'response' => $response,
                    'headers' => $headers,
                    'user_id' => $user_id,
                    'instrument_code' => $instrument_code,
                ),
            );
            CakeLog::write(LOG_ERROR, $error['message']);
            throw new InternalErrorException($error['message']);
            return false;
        }

        return json_decode($response, true);
    }

    /**
     * Convenience method for serverPost()
     * Includes OAuth headers by default
     */
    public function post($url, $data, $access_token = null): object
    {
        // CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); url:' . $url . '; data:' . print_r($data, true));

        if ($access_token === null)
            $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');

        $default_headers = array(
            'Content-Type' => 'application/json',
            'Authorization' => 'Bearer ' . $access_token,
        );

        $headers = array();
        foreach($default_headers as $header => $value){
            array_push($headers, "$header: $value");
        }

		$options = array('http' => array(
            'method' => 'POST',
            'header' => implode($headers, "\r\n"),
            'content' => json_encode($data),
        ));

        $response = $this->httpRequest(
            $url,
            $options,
            $response_headers
        );

        $results = json_decode($response);

        if (
            !property_exists($results, 'ok') or
            $results->ok != true or

            !property_exists($results, 'valid') or
            $results->valid != true
        ){
            CakeLog::write(LOG_ERROR, __CLASS__ . '.' . __FUNCTION__ . '(), POST error; data:' . print_r($data, true));
            CakeLog::write(LOG_ERROR, __CLASS__ . '.' . __FUNCTION__ . '(), response:' . print_r($response, true));
            CakeLog::write(LOG_ERROR, __CLASS__ . '.' . __FUNCTION__ . '(), response headers:' . print_r($response_headers, true));

            throw new InternalErrorException('Error POSTing to CS');
        }

        return $results;
    }

    /**
     * Generic PUT
     */
    public function put($url, $data, $access_token = null): array
    {
        if ($access_token == null)
            $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');

        $HttpSocket = new HttpSocket();
        $response = $HttpSocket->put(
            $url,
            json_encode($data),
            array(
                'header' => array(
                    'Content-Type' => 'application/json',
                    'Authorization' => 'Bearer ' . $access_token,
                ),
            )
        );

        if ($response->code == 200){
            return json_decode($response->body, true);
        }

        $error = array(
            'message' => "Error with PUT to $url",
            'code' => $response->code,
            'raw' => array(
                'response' => $response,
                'headers' => $response->headers,
            ),
        );

        CakeLog::write(LOG_ERROR, "Error in put(). URL: $url. Data: " . print_r($data, true) . ". Error: " . print_r($error,1));

        $this->errorCallback($error);
        switch ($response->code){
            case 404:
                throw new NotFoundException($error['message']);
                break;
        }
        return $error;
    }

    /**
     *
     */
    public function add_questionnaire_response($user_id, $data, $entry_method=null): object
    {
        $url = implode(array(
                $this->strategy['base_url'],
                'patient', '/',
                $user_id, '/',
                'assessment',
            ));

        if ($entry_method){
            $url .= "?entry_method=$entry_method";
        }

        return $this->post($url, $data);
    }

    public function update_questionnaire_response($user_id, $data, $entry_method=null): array
    {
        $url = implode(array(
                $this->strategy['base_url'],
                'patient', '/',
                $user_id, '/',
                'assessment',
            ));

        if ($entry_method){
            $url .= "?entry_method=$entry_method";
        }

        return $this->put($url, $data);
    }

    /**
     * PUT Truenth status for user/intervention dyad
     */
    public function put_user_intervention($data): void
    {
        CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); data:' . print_r($data, true));

        if (strlen(SERVICE_TOKEN) == 0) {
            CakeLog::write(LOG_ERROR, "Error in " . __FUNCTION__ . ": SERVICE_TOKEN is undefined.");
            return;
        }

        $service_token = SERVICE_TOKEN;

        $interventionId = 'self_management';
        if (strpos(INSTANCE_ID, 'p3p') !== false)
            $interventionId = 'decision_support_p3p';

        $url = $this->strategy['base_url'] . "intervention/$interventionId";
        // https://truenth-dev.cirg.washington.edu/api/intervention/decision_support_p3p

        $this->put($url, $data, $service_token);
    }

    /**
     * 
     */
    public function post_report($user_id, $filePath): void
    {
        $access_token = CakeSession::read('OPAUTH_ACCESS_TOKEN');
/*
        if (strlen(SERVICE_TOKEN) == 0) {
            CakeLog::write(LOG_ERROR, "Error in " . __FUNCTION__ . ": SERVICE_TOKEN is undefined.");
            return;
        }

        $service_token = SERVICE_TOKEN;
 */
        $url = implode(array(
                $this->strategy['base_url'],
                'user', '/',
                $user_id, '/',
                'patient_report',
            ));

        $fileSize = filesize($filePath);

        if(!file_exists($filePath)) {
                $out['status'] = 'error';
                    $out['message'] = 'File not found.';
                    exit(json_encode($out));
        }

        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $finfo = finfo_file($finfo, $filePath);

        //using curl because, need to send the POST as multipart:form/data and include the attachment with a parameter name and a file name in the content disposition (these are all things that a browser does automatically, and curl -F emulates). Just sending the raw PDF data without those ingredients doesn't work.

        $cFile = new CURLFile($filePath, $finfo, basename($filePath));
        $data = array( "filedata" => $cFile, "filename" => $cFile->postname);

        $cURL = curl_init($url);
        curl_setopt($cURL, CURLOPT_RETURNTRANSFER, true);

        // This is not mandatory, but is a good practice.
        curl_setopt($cURL, CURLOPT_HTTPHEADER,
            array('Content-Type: multipart/form-data',
                    "Authorization: Bearer $access_token"
                    //"Authorization: Bearer $service_token"
        ));
        curl_setopt($cURL, CURLOPT_POST, true);
        curl_setopt($cURL, CURLOPT_POSTFIELDS, $data);
        curl_setopt($cURL, CURLOPT_INFILESIZE, $fileSize);
        curl_setopt($cURL, CURLINFO_HEADER_OUT, true);

        $response = curl_exec($cURL);
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); response from server:' . print_r($response, true));
        $httpcode = curl_getinfo($cURL, CURLINFO_HTTP_CODE);
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '(); response code from server:' . print_r($httpcode, true));
        $header_out = curl_getinfo($cURL, CURLINFO_HEADER_OUT);
        //CakeLog::write(LOG_DEBUG, __CLASS__ . '.' . __FUNCTION__ . '();  CURLINFO_HEADER_OUT:' . print_r($header_out, true));
        if ($httpcode != 200){
            $error = array(
                'code' => 'pro_report_error',
                'message' => 'Failed when attempting to store PRO report',
                'raw' => array(
                    'response' => $response,
                    'headers' => curl_getinfo($cURL, CURLINFO_HEADER_OUT)
                )
            );
            CakeLog::write(LOG_ERROR, __CLASS__ . '.' . __FUNCTION__ . '(); error:' . print_r($error, true));
            $this->errorCallback($error);
        }
        curl_close($cURL);
    }
}
