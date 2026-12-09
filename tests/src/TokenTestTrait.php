<?php declare(strict_types=1);

namespace UsefulTeam\Tests\JwtAuth;

use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Cookie\SetCookie;
use Psr\Http\Message\ResponseInterface;

/**
 * Helpers for tests that log in throwaway users and use their tokens.
 *
 * Each test's users are created and deleted through the REST API with the
 * administrator account from the USERNAME and PASSWORD settings. Helpers that
 * act on the site directly run WP-CLI through the command in the environment
 * variable JWT_AUTH_TEST_WP_CLI, e.g. "wp --path=/var/www/html"; tests that
 * need them are skipped when it is not set.
 */
trait TokenTestTrait {

  use RestTestTrait;

  private ?string $adminToken = null;

  /**
   * @var int[]
   */
  private array $createdUsers = [];

  protected function tearDown(): void {
    foreach ($this->createdUsers as $userId) {
      $this->client->delete("/wp-json/wp/v2/users/{$userId}", [
        'headers' => ['Authorization' => 'Bearer ' . $this->adminToken()],
        'query' => ['force' => 'true', 'reassign' => 1],
      ]);
    }
  }

  private function adminToken(): string {
    if (!$this->adminToken) {
      $response = $this->client->post('/wp-json/jwt-auth/v1/token', [
        'form_params' => ['username' => $this->username, 'password' => $this->password],
        'cookies' => new CookieJar(),
      ]);
      $this->adminToken = json_decode((string) $response->getBody(), true)['data']['token'];
    }
    return $this->adminToken;
  }

  /**
   * Creates a subscriber with a random name and password.
   */
  private function createUser(): array {
    $name = 'jwt-test-' . bin2hex(random_bytes(4));
    $password = bin2hex(random_bytes(12));
    $response = $this->client->post('/wp-json/wp/v2/users', [
      'headers' => ['Authorization' => 'Bearer ' . $this->adminToken()],
      'json' => [
        'username' => $name,
        'email' => "$name@example.test",
        'password' => $password,
        'roles' => ['subscriber'],
      ],
    ]);
    $body = json_decode((string) $response->getBody(), true);
    $this->assertEquals(201, $response->getStatusCode(), (string) json_encode($body));
    $this->createdUsers[] = $body['id'];
    return ['id' => $body['id'], 'username' => $name, 'password' => $password];
  }

  /**
   * Logs in with username and password.
   *
   * @param bool $body Whether to ask for the refresh token in the response body (token_transport=body).
   * @param bool $json Whether to send the request as JSON rather than form data.
   *
   * @return array The access token ('token'), the refresh token ('refresh_token', from the body or the
   *   cookie), the decoded response ('body') and what the response did with the cookie ('cookie').
   */
  private function login(array $user, ?string $device = null, bool $body = false, bool $json = false): array {
    $params = ['username' => $user['username'], 'password' => $user['password']];
    if ($device !== null) {
      $params['device'] = $device;
    }
    if ($body) {
      $params['token_transport'] = 'body';
    }
    $response = $this->client->post('/wp-json/jwt-auth/v1/token', [
      $json ? 'json' : 'form_params' => $params,
      'cookies' => new CookieJar(),
    ]);
    $decoded = json_decode((string) $response->getBody(), true);
    $this->assertEquals(200, $response->getStatusCode(), (string) json_encode($decoded));
    $cookie = $this->refreshCookie($response);
    $refreshToken = $body ? ($decoded['data']['refresh_token'] ?? null) : ($cookie['value'] ?? null);
    $this->assertNotEmpty($refreshToken, 'The login must issue a refresh token.');
    return [
      'token' => $decoded['data']['token'],
      'refresh_token' => $refreshToken,
      'body' => $decoded,
      'cookie' => $cookie,
    ];
  }

  /**
   * Sends a request to one of the token endpoints.
   *
   * @param string      $path   The endpoint, e.g. 'token', 'token/refresh' or 'token/revoke'.
   * @param array       $params The request parameters (refresh_token, device, token_transport, ...).
   * @param string|null $cookie The refresh token to send as the refresh_token cookie, if any.
   * @param bool        $json   Whether to send the parameters as JSON rather than form data.
   *
   * @return array The status code ('status'), the decoded body ('body') and what the response did with the
   *   cookie ('cookie': null if nothing, else ['value' => ..., 'expired' => bool]).
   */
  private function post(string $path, array $params = [], ?string $cookie = null, bool $json = false): array {
    $cookies = new CookieJar();
    if ($cookie !== null) {
      $cookies->setCookie(new SetCookie([
        'Domain' => $this->getDomain(),
        'Name' => 'refresh_token',
        'Value' => $cookie,
        'Discard' => true,
      ]));
    }
    $options = ['cookies' => $cookies];
    if ($params) {
      $options[$json ? 'json' : 'form_params'] = $params;
    }
    $response = $this->client->post("/wp-json/jwt-auth/v1/$path", $options);
    return [
      'status' => $response->getStatusCode(),
      'body' => json_decode((string) $response->getBody(), true),
      'cookie' => $this->refreshCookie($response),
    ];
  }

  /**
   * What a response did with the refresh_token cookie.
   *
   * @return array|null Null if it sent no refresh_token cookie, else the value and whether it expires the cookie.
   */
  private function refreshCookie(ResponseInterface $response): ?array {
    $found = null;
    foreach ($response->getHeader('Set-Cookie') as $header) {
      $cookie = SetCookie::fromString($header);
      if ($cookie->getName() !== 'refresh_token') {
        continue;
      }
      $expires = $cookie->getExpires();
      $found = [
        'value' => $cookie->getValue(),
        'expired' => $cookie->getMaxAge() === 0 || ($expires !== null && $expires < time()),
      ];
    }
    return $found;
  }

  private function assertCookieExpired(array $result, string $message = ''): void {
    $this->assertNotNull($result['cookie'], $message ?: 'The response must expire the refresh_token cookie.');
    $this->assertTrue($result['cookie']['expired'], $message ?: 'The response must expire the refresh_token cookie.');
  }

  /**
   * Uses a refresh token to log in at /token, with the token in the body.
   */
  private function bodyRefreshLogin(string $refreshToken, ?string $device = null, bool $json = false): array {
    $params = ['refresh_token' => $refreshToken];
    if ($device !== null) {
      $params['device'] = $device;
    }
    return $this->post('token', $params, null, $json);
  }

  /**
   * Uses a refresh token to log in at /token, with the token in the cookie.
   */
  private function cookieRefreshLogin(string $refreshToken, ?string $device = null): array {
    return $this->post('token', $device !== null ? ['device' => $device] : [], $refreshToken);
  }

  /**
   * Validates an access token, returning the status code.
   */
  private function validate(string $token): int {
    $response = $this->client->post('/wp-json/jwt-auth/v1/token/validate', [
      'headers' => ['Authorization' => "Bearer $token"],
    ]);
    return $response->getStatusCode();
  }

  /**
   * Logs in to wp-admin and returns a client holding the login cookies.
   */
  private function wpAdminSession(string $username, string $password): Client {
    $cookies = new CookieJar();
    $cookies->setCookie(new SetCookie([
      'Domain' => $this->getDomain(),
      'Name' => 'wordpress_test_cookie',
      'Value' => 'WP Cookie check',
      'Discard' => true,
    ]));
    $client = new Client(['cookies' => $cookies] + $this->httpClientConfig);
    $client->post('/wp-login.php', [
      'form_params' => [
        'log' => $username,
        'pwd' => $password,
        'testcookie' => 1,
        'redirect_to' => '/wp-admin/profile.php',
      ],
    ]);
    return $client;
  }

  private function profilePage(Client $session): string {
    $response = $session->get('/wp-admin/profile.php');
    $page = (string) $response->getBody();
    $this->assertEquals(200, $response->getStatusCode());
    $this->assertStringContainsString('Connected Devices', $page);
    return $page;
  }

  private function removeDevice(array $user, string $device): array {
    $session = $this->wpAdminSession($user['username'], $user['password']);
    $page = $this->profilePage($session);
    preg_match("/'nonce': '([a-f0-9]+)'/", $page, $matches);
    $this->assertNotEmpty($matches[1] ?? null);
    $response = $session->post('/wp-admin/admin-ajax.php', [
      'form_params' => [
        'action' => 'remove_device',
        'user_id' => $user['id'],
        'device' => $device,
        'nonce' => $matches[1],
      ],
    ]);
    return (array) json_decode((string) $response->getBody(), true);
  }

  /**
   * The devices listed for a user.
   */
  private function listedDevices(int $userId): array {
    $session = $this->wpAdminSession($this->username, $this->password);
    $page = (string) $session->get("/wp-admin/user-edit.php?user_id={$userId}")->getBody();
    preg_match_all('#<h3>(.*?)</h3>#', $page, $matches);
    return $matches[1];
  }

  /**
   * The refresh tokens stored for a user, by device.
   */
  private function storedRefreshTokens(int $userId): array {
    $output = $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf('echo wp_json_encode( get_user_meta( %d, "jwt_auth_refresh_tokens", true ) );', $userId))));
    return (array) json_decode($output, true);
  }

  private function requireWpCli(): void {
    if (!getenv('JWT_AUTH_TEST_WP_CLI')) {
      $this->markTestSkipped('Set JWT_AUTH_TEST_WP_CLI to the WP-CLI command for the test site to run this test.');
    }
  }

  private function wpCli(string $args): string {
    $output = [];
    exec(getenv('JWT_AUTH_TEST_WP_CLI') . ' ' . $args . ' 2>/dev/null', $output, $status);
    $this->assertEquals(0, $status, "WP-CLI command failed: $args");
    return implode("\n", $output);
  }

}
