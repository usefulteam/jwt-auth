<?php declare(strict_types=1);

namespace UsefulTeam\Tests\JwtAuth;

use GuzzleHttp\Exception\GuzzleException;
use PHPUnit\Framework\TestCase;

/**
 * Refresh tokens sent and received in the request and response body
 * (refresh_token parameter, token_transport=body), for apps that cannot use
 * cookies.
 */
final class BodyTransportTest extends TestCase {

  use TokenTestTrait;

  /**
   * @throws GuzzleException
   */
  public function testLoginReturnsRefreshTokenInBody(): void {
    $user = $this->createUser();

    foreach (['form' => false, 'json' => true] as $kind => $json) {
      $device = "$kind phone";
      $login = $this->login($user, $device, true, $json);

      $this->assertMatchesRegularExpression('/^' . $user['id'] . '\.[0-9a-f]{64}$/', $login['refresh_token'], "$kind: refresh token in data.refresh_token");
      $this->assertCookieExpired($login, "$kind: a body login expires any refresh cookie rather than setting one");
      $this->assertContains($device, $this->listedDevices($user['id']), "$kind: the device is listed");
      $this->assertEquals(200, $this->validate($login['token']));
    }
  }

  /**
   * Without token_transport=body, the refresh token is a cookie and not in the body, as before.
   *
   * @throws GuzzleException
   */
  public function testCookieLoginUnchanged(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'phone');
    $this->assertArrayNotHasKey('refresh_token', $login['body']['data']);
    $this->assertFalse($login['cookie']['expired']);
    $this->assertEquals(200, $this->cookieRefreshLogin($login['refresh_token'], 'phone')['status']);
  }

  /**
   * @throws GuzzleException
   */
  public function testRefreshLoginWithBodyToken(): void {
    $user = $this->createUser();

    foreach (['form' => false, 'json' => true] as $kind => $json) {
      $login = $this->login($user, "$kind phone", true, $json);
      $result = $this->bodyRefreshLogin($login['refresh_token'], "$kind phone", $json);
      $this->assertEquals(200, $result['status'], "$kind: " . json_encode($result['body']));
      $this->assertEquals(200, $this->validate($result['body']['data']['token']));
      // A refresh-token login does not rotate the refresh token: it keeps working.
      $this->assertArrayNotHasKey('refresh_token', $result['body']['data']);
      $this->assertEquals(200, $this->bodyRefreshLogin($login['refresh_token'], "$kind phone", $json)['status']);
    }

    // Without a device.
    $login = $this->login($user, null, true);
    $this->assertEquals(200, $this->bodyRefreshLogin($login['refresh_token'])['status']);
  }

  /**
   * @throws GuzzleException
   */
  public function testBodyTokenIsChecked(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'phone', true);
    [$userId] = explode('.', $login['refresh_token']);

    // Wrong secret.
    $result = $this->bodyRefreshLogin($userId . '.' . str_repeat('0', 64), 'phone');
    $this->assertEquals(401, $result['status']);
    $this->assertEquals('jwt_auth_obsolete_refresh_token', $result['body']['code']);
    // Malformed.
    $this->assertEquals(401, $this->bodyRefreshLogin('not-a-token', 'phone')['status']);
    // Another device's name.
    $this->assertEquals(401, $this->bodyRefreshLogin($login['refresh_token'], 'tablet')['status']);
    // Not a string.
    $result = $this->post('token', ['refresh_token' => ['x'], 'device' => 'phone'], null, true);
    $this->assertEquals(401, $result['status']);
    // Neither credentials nor a refresh token.
    $result = $this->post('token', ['device' => 'phone']);
    $this->assertEquals(401, $result['status']);
    $this->assertEquals('jwt_auth_missing_credentials', $result['body']['code']);
    $result = $this->post('token');
    $this->assertEquals('jwt_auth_missing_credentials', $result['body']['code']);
  }

  /**
   * A refresh token in the URL is ignored, so it is not left in server logs.
   *
   * @throws GuzzleException
   */
  public function testRefreshTokenInUrlIsIgnored(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'phone', true);
    $query = ['refresh_token' => $login['refresh_token'], 'device' => 'phone'];

    foreach (['token', 'token/refresh'] as $path) {
      $response = $this->client->post("/wp-json/jwt-auth/v1/$path", ['query' => $query]);
      $this->assertEquals(401, $response->getStatusCode(), $path);
    }
    $this->client->post('/wp-json/jwt-auth/v1/token/revoke', ['query' => $query]);
    $this->assertEquals(200, $this->bodyRefreshLogin($login['refresh_token'], 'phone')['status']);
  }

  /**
   * @throws GuzzleException
   */
  public function testExpiredBodyTokenIsRefused(): void {
    $this->requireWpCli();
    $user = $this->createUser();
    $login = $this->login($user, 'phone', true);

    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf(
      '$t = get_user_meta( %1$d, "jwt_auth_refresh_tokens", true ); $t["phone"]["expires"] = time() - 1; update_user_meta( %1$d, "jwt_auth_refresh_tokens", $t );',
      $user['id']
    ))));

    $result = $this->bodyRefreshLogin($login['refresh_token'], 'phone');
    $this->assertEquals(401, $result['status']);
    $this->assertEquals('jwt_auth_expired_refresh_token', $result['body']['code']);
    $this->assertEquals(401, $this->post('token/refresh', ['refresh_token' => $login['refresh_token'], 'device' => 'phone'])['status']);
  }

  /**
   * /token/refresh rotates the refresh token, returning the new one in the
   * body with token_transport=body and in the cookie otherwise.
   *
   * @throws GuzzleException
   */
  public function testRefreshEndpointRotatesBodyToken(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'phone', true);

    // New token in the body.
    $result = $this->post('token/refresh', ['refresh_token' => $login['refresh_token'], 'device' => 'phone', 'token_transport' => 'body'], null, true);
    $this->assertEquals(200, $result['status'], json_encode($result['body']));
    $rotated = $result['body']['refresh_token'];
    $this->assertNotEquals($login['refresh_token'], $rotated);
    $this->assertCookieExpired($result);
    // The old one is refused, the new one works.
    $this->assertEquals(401, $this->bodyRefreshLogin($login['refresh_token'], 'phone')['status']);
    $this->assertEquals(200, $this->bodyRefreshLogin($rotated, 'phone')['status']);

    // Body token in, no token_transport: the new token comes back as a cookie.
    $result = $this->post('token/refresh', ['refresh_token' => $rotated, 'device' => 'phone']);
    $this->assertEquals(200, $result['status']);
    $this->assertArrayNotHasKey('refresh_token', $result['body']);
    $this->assertFalse($result['cookie']['expired']);
    $this->assertNotEquals($rotated, $result['cookie']['value']);
    $this->assertEquals(401, $this->bodyRefreshLogin($rotated, 'phone')['status']);
    $this->assertEquals(200, $this->cookieRefreshLogin($result['cookie']['value'], 'phone')['status']);

    // No token at all.
    $result = $this->post('token/refresh', ['device' => 'phone']);
    $this->assertEquals(401, $result['status']);
    $this->assertEquals('jwt_auth_no_auth_cookie', $result['body']['code']);
  }

  /**
   * A refresh token from the HttpOnly cookie never comes back in the response body, even with
   * token_transport=body, so scripts on the page cannot read it out.
   *
   * @throws GuzzleException
   */
  public function testCookieTokenNeverReturnedInBody(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'laptop');

    foreach ([false, true] as $json) {
      // /token: a refresh-token login, no new refresh token and the cookie is left alone.
      $result = $this->post('token', ['device' => 'laptop', 'token_transport' => 'body'], $login['refresh_token'], $json);
      $this->assertEquals(200, $result['status'], json_encode($result['body']));
      $this->assertArrayNotHasKey('refresh_token', $result['body']['data']);
      $this->assertArrayNotHasKey('refresh_token', $result['body']);
      $this->assertNull($result['cookie']);
    }

    $current = $login['refresh_token'];
    foreach ([false, true] as $json) {
      // /token/refresh: rotated back into the cookie, never into the body.
      $result = $this->post('token/refresh', ['device' => 'laptop', 'token_transport' => 'body'], $current, $json);
      $this->assertEquals(200, $result['status'], json_encode($result['body']));
      $this->assertArrayNotHasKey('refresh_token', $result['body']);
      $this->assertNotNull($result['cookie']);
      $this->assertFalse($result['cookie']['expired']);
      $this->assertNotEquals($current, $result['cookie']['value']);
      $this->assertStringNotContainsString($result['cookie']['value'], json_encode($result['body']));
      // The old cookie token is refused, the new one works.
      $this->assertEquals(401, $this->cookieRefreshLogin($current, 'laptop')['status']);
      $current = $result['cookie']['value'];
      $this->assertEquals(200, $this->cookieRefreshLogin($current, 'laptop')['status']);
    }

    // An empty body token with token_transport=body still counts as a cookie token.
    $result = $this->post('token/refresh', ['refresh_token' => '', 'device' => 'laptop', 'token_transport' => 'body'], $current);
    $this->assertEquals(200, $result['status'], json_encode($result['body']));
    $this->assertArrayNotHasKey('refresh_token', $result['body']);
    $this->assertFalse($result['cookie']['expired']);
  }

  /**
   * A token in the body is used rather than the cookie; with no body token the cookie still works.
   *
   * @throws GuzzleException
   */
  public function testBodyTokenTakesPrecedenceOverCookie(): void {
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true);
    $tablet = $this->login($user, 'tablet');

    // Valid body token for "phone", cookie for "tablet": the body token is checked against "phone".
    $result = $this->post('token', ['refresh_token' => $phone['refresh_token'], 'device' => 'phone'], $tablet['refresh_token']);
    $this->assertEquals(200, $result['status']);
    // Invalid body token, valid cookie: the body token is used, so refused.
    $result = $this->post('token', ['refresh_token' => $user['id'] . '.bad', 'device' => 'tablet'], $tablet['refresh_token']);
    $this->assertEquals(401, $result['status']);
    $result = $this->post('token/refresh', ['refresh_token' => $user['id'] . '.bad', 'device' => 'tablet'], $tablet['refresh_token']);
    $this->assertEquals(401, $result['status']);
    // An empty body token falls back to the cookie.
    $result = $this->post('token', ['refresh_token' => '', 'device' => 'tablet'], $tablet['refresh_token']);
    $this->assertEquals(200, $result['status']);
    // No body token: the cookie works.
    $this->assertEquals(200, $this->cookieRefreshLogin($tablet['refresh_token'], 'tablet')['status']);
  }

  /**
   * Every 3.0.3 revocation also applies to refresh tokens sent in the body.
   *
   * @throws GuzzleException
   */
  public function testPasswordChangeRevokesBodyTokens(): void {
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true, true);
    $noDevice = $this->login($user, null, true);

    $response = $this->client->post('/wp-json/wp/v2/users/me', [
      'headers' => ['Authorization' => 'Bearer ' . $phone['token']],
      'json' => ['password' => $user['password'] . '-changed'],
    ]);
    $this->assertEquals(200, $response->getStatusCode());

    $this->assertBodyRevoked($phone, 'phone');
    $this->assertBodyRevoked($noDevice, null);
  }

  /**
   * @throws GuzzleException
   */
  public function testSetPasswordAndResetRevokeBodyTokens(): void {
    $this->requireWpCli();
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true);
    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf('wp_set_password( "changed-%s", %d );', uniqid(), $user['id']))));
    $this->assertBodyRevoked($phone, 'phone');

    $user['password'] = 'p-' . bin2hex(random_bytes(8));
    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf('wp_set_password( "%s", %d );', $user['password'], $user['id']))));
    $phone = $this->login($user, 'phone', true);
    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf('reset_password( get_userdata( %d ), "reset-%s" );', $user['id'], uniqid()))));
    $this->assertBodyRevoked($phone, 'phone');
  }

  /**
   * @throws GuzzleException
   */
  public function testDeviceRemovalRevokesBodyToken(): void {
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true);
    $tablet = $this->login($user, 'tablet', true);

    $this->assertTrue($this->removeDevice($user, 'phone')['success']);

    $this->assertBodyRevoked($phone, 'phone');
    $this->assertNotContains('phone', $this->listedDevices($user['id']));
    $this->assertEquals(200, $this->bodyRefreshLogin($tablet['refresh_token'], 'tablet')['status']);
  }

  /**
   * A body token for a device that is not listed is refused and does not add the device back.
   *
   * @throws GuzzleException
   */
  public function testBodyTokenForUnlistedDeviceIsRefused(): void {
    $this->requireWpCli();
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true);
    $this->wpCli("user meta delete {$user['id']} jwt_auth_device phone");

    $this->assertEquals(401, $this->bodyRefreshLogin($phone['refresh_token'], 'phone')['status']);
    $this->assertEquals(401, $this->post('token/refresh', ['refresh_token' => $phone['refresh_token'], 'device' => 'phone', 'token_transport' => 'body'])['status']);
    $this->assertNotContains('phone', $this->listedDevices($user['id']));
  }

  /**
   * send_refresh_token( $user, $request ) keeps working for code that calls
   * it, and the refresh token filters still apply.
   *
   * @throws GuzzleException
   */
  public function testSendRefreshTokenKeepsItsSignature(): void {
    $this->requireWpCli();
    $user = $this->createUser();
    $expires = time() + 1234;

    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf(
      'add_filter( "jwt_auth_refresh_expire", function () { return %d; } );'
      . ' $request = new WP_REST_Request( "POST", "/jwt-auth/v1/token" ); $request->set_param( "device", "cli" );'
      . ' ( new JWTAuth\Auth() )->send_refresh_token( get_userdata( %d ), $request );',
      $expires,
      $user['id']
    ))));

    $stored = $this->storedRefreshTokens($user['id']);
    $this->assertArrayHasKey('cli', $stored);
    $this->assertEquals($expires, $stored['cli']['expires']);
    $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $stored['cli']['token']);
  }

  /**
   * The login response filter applies to body logins, and the refresh token
   * is added to what it returns.
   *
   * @throws GuzzleException
   */
  public function testValidCredentialResponseFilterApplies(): void {
    $this->requireWpCli();
    $muPlugin = 'wp-content/mu-plugins/jwt-auth-test-filter.php';
    $code = '<?php add_filter( "jwt_auth_valid_credential_response", function ( $response ) { $response["data"]["filtered"] = true; return $response; } );';
    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf(
      'wp_mkdir_p( ABSPATH . "wp-content/mu-plugins" ); file_put_contents( ABSPATH . "%s", %s );',
      $muPlugin,
      var_export($code, true)
    ))));
    try {
      $user = $this->createUser();
      $login = $this->login($user, 'phone', true);
      $this->assertTrue($login['body']['data']['filtered']);
      $this->assertNotEmpty($login['body']['data']['refresh_token']);
    } finally {
      $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf('unlink( ABSPATH . "%s" );', $muPlugin))));
    }
  }

  // ---------------------------------------------------------------------------

  /**
   * Asserts that a login's refresh token is refused in the body on both
   * endpoints, and its access token is refused.
   */
  private function assertBodyRevoked(array $login, ?string $device): void {
    $label = $device ?? '(none)';
    $params = ['refresh_token' => $login['refresh_token']] + ($device !== null ? ['device' => $device] : []);
    $this->assertEquals(401, $this->post('token', $params)['status'], "Refresh-token login for device $label must be refused.");
    $this->assertEquals(401, $this->post('token/refresh', $params + ['token_transport' => 'body'])['status'], "Token refresh for device $label must be refused.");
    $this->assertEquals(401, $this->validate($login['token']), "Access token for device $label must be refused.");
  }

}
