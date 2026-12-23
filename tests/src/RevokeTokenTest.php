<?php declare(strict_types=1);

namespace UsefulTeam\Tests\JwtAuth;

use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Promise\Utils;
use PHPUnit\Framework\TestCase;

/**
 * POST /token/revoke logs out the one device whose refresh token is
 * presented, and nothing else.
 */
final class RevokeTokenTest extends TestCase {

  use TokenTestTrait;

  /**
   * @throws GuzzleException
   */
  public function testRevokeWithBodyToken(): void {
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true, true);
    $tablet = $this->login($user, 'tablet', true);
    $noDevice = $this->login($user);

    $result = $this->post('token/revoke', ['refresh_token' => $phone['refresh_token'], 'device' => 'phone'], null, true);
    $this->assertRevokedResponse($result);

    $this->assertLoggedOut($phone, 'phone');
    $this->assertNotContains('phone', $this->listedDevices($user['id']));

    // The user's other devices still work.
    $this->assertEquals(200, $this->bodyRefreshLogin($tablet['refresh_token'], 'tablet')['status']);
    $this->assertEquals(200, $this->validate($tablet['token']));
    $this->assertEquals(200, $this->cookieRefreshLogin($noDevice['refresh_token'])['status']);
    $this->assertContains('tablet', $this->listedDevices($user['id']));
  }

  /**
   * @throws GuzzleException
   */
  public function testRevokeWithCookie(): void {
    $user = $this->createUser();
    $phone = $this->login($user, 'phone');
    $tablet = $this->login($user, 'tablet');

    $result = $this->post('token/revoke', ['device' => 'phone'], $phone['refresh_token']);
    $this->assertRevokedResponse($result);

    $this->assertLoggedOut($phone, 'phone');
    $this->assertEquals(200, $this->cookieRefreshLogin($tablet['refresh_token'], 'tablet')['status']);
  }

  /**
   * Without a device, the refresh token stored without a device is revoked.
   *
   * @throws GuzzleException
   */
  public function testRevokeWithoutDevice(): void {
    $user = $this->createUser();
    $noDevice = $this->login($user, null, true);
    $phone = $this->login($user, 'phone', true);

    $this->assertRevokedResponse($this->post('token/revoke', ['refresh_token' => $noDevice['refresh_token']]));

    $this->assertEquals(401, $this->bodyRefreshLogin($noDevice['refresh_token'])['status']);
    $this->assertEquals(200, $this->bodyRefreshLogin($phone['refresh_token'], 'phone')['status']);
  }

  /**
   * The device is logged out under the name it is listed under, as when it
   * is removed from the user's connected devices.
   *
   * @throws GuzzleException
   */
  public function testRevokeUsesListedDeviceName(): void {
    $user = $this->createUser();
    $myPhone = $this->login($user, 'My-Phone!', true);
    $this->assertContains('MyPhone', $this->listedDevices($user['id']));

    $this->assertRevokedResponse($this->post('token/revoke', ['refresh_token' => $myPhone['refresh_token'], 'device' => 'My-Phone!']));

    $this->assertEquals(401, $this->bodyRefreshLogin($myPhone['refresh_token'], 'My-Phone!')['status']);
    $this->assertNotContains('MyPhone', $this->listedDevices($user['id']));
    $this->assertEquals(401, $this->validate($myPhone['token']));
  }

  /**
   * Revoke deletes nothing unless the refresh token presented is genuine.
   *
   * @throws GuzzleException
   */
  public function testRevokeCannotTouchOthers(): void {
    $this->requireWpCli();
    $victim = $this->createUser();
    $attacker = $this->createUser();
    $victimPhone = $this->login($victim, 'phone', true);
    $victimCookie = $this->login($victim, 'laptop');
    $victimNoDevice = $this->login($victim, null, true);
    $attackerPhone = $this->login($attacker, 'phone', true);
    $attackerTablet = $this->login($attacker, 'tablet', true);
    [, $attackerSecret] = explode('.', $attackerPhone['refresh_token']);
    $victimBefore = $this->storedRefreshTokens($victim['id']);
    $attackerBefore = $this->storedRefreshTokens($attacker['id']);

    $attempts = [
      // A made-up token naming the victim's id and device.
      ['refresh_token' => $victim['id'] . '.x', 'device' => 'phone'],
      ['refresh_token' => $victim['id'] . '.' . str_repeat('0', 64), 'device' => 'phone'],
      ['refresh_token' => $victim['id'] . '.', 'device' => 'phone'],
      ['refresh_token' => $victim['id'] . '.x'],
      // The attacker's real secret with the victim's id and device.
      ['refresh_token' => $victim['id'] . '.' . $attackerSecret, 'device' => 'phone'],
      // The attacker's real token with another device's name.
      ['refresh_token' => $attackerPhone['refresh_token'], 'device' => 'tablet'],
      ['refresh_token' => $attackerPhone['refresh_token']],
      // No token.
      ['device' => 'phone'],
      [],
    ];
    foreach ($attempts as $params) {
      $this->assertRevokedResponse($this->post('token/revoke', $params), json_encode($params));
    }
    // A made-up cookie.
    $this->assertRevokedResponse($this->post('token/revoke', ['device' => 'laptop'], $victim['id'] . '.x'));

    $this->assertEquals($victimBefore, $this->storedRefreshTokens($victim['id']));
    $this->assertEquals($attackerBefore, $this->storedRefreshTokens($attacker['id']));
    $this->assertEqualsCanonicalizing(['phone', 'laptop'], $this->listedDevices($victim['id']));
    $this->assertEqualsCanonicalizing(['phone', 'tablet'], $this->listedDevices($attacker['id']));

    $this->assertEquals(200, $this->bodyRefreshLogin($victimPhone['refresh_token'], 'phone')['status']);
    $this->assertEquals(200, $this->cookieRefreshLogin($victimCookie['refresh_token'], 'laptop')['status']);
    $this->assertEquals(200, $this->bodyRefreshLogin($victimNoDevice['refresh_token'])['status']);
    $this->assertEquals(200, $this->validate($victimPhone['token']));
    $this->assertEquals(200, $this->bodyRefreshLogin($attackerPhone['refresh_token'], 'phone')['status']);
    $this->assertEquals(200, $this->bodyRefreshLogin($attackerTablet['refresh_token'], 'tablet')['status']);
  }

  /**
   * Revoke answers the same whatever the token, so it reveals nothing, and
   * a second revoke of the same token is harmless.
   *
   * @throws GuzzleException
   */
  public function testRevokeAnswersTheSameEitherWay(): void {
    $this->requireWpCli();
    $user = $this->createUser();
    $phone = $this->login($user, 'phone', true);
    $tablet = $this->login($user, 'tablet', true);

    $first = $this->post('token/revoke', ['refresh_token' => $phone['refresh_token'], 'device' => 'phone']);
    $this->assertRevokedResponse($first);
    $again = $this->post('token/revoke', ['refresh_token' => $phone['refresh_token'], 'device' => 'phone']);
    $this->assertRevokedResponse($again);
    $missing = $this->post('token/revoke');
    $wrong = $this->post('token/revoke', ['refresh_token' => $user['id'] . '.' . str_repeat('a', 64), 'device' => 'tablet']);
    foreach ([$again, $missing, $wrong] as $result) {
      $this->assertEquals($first['body'], $result['body']);
    }

    // An expired token is still genuine, so it is revoked, with the same answer.
    $this->wpCli(sprintf('eval %s', escapeshellarg(sprintf(
      '$t = get_user_meta( %1$d, "jwt_auth_refresh_tokens", true ); $t["tablet"]["expires"] = time() - 1; update_user_meta( %1$d, "jwt_auth_refresh_tokens", $t );',
      $user['id']
    ))));
    $expired = $this->post('token/revoke', ['refresh_token' => $tablet['refresh_token'], 'device' => 'tablet']);
    $this->assertEquals($first['body'], $expired['body']);
    $this->assertArrayNotHasKey('tablet', $this->storedRefreshTokens($user['id']));
    $this->assertNotContains('tablet', $this->listedDevices($user['id']));
  }

  /**
   * Revoke only accepts POST.
   *
   * @throws GuzzleException
   */
  public function testRevokeRequiresPost(): void {
    $response = $this->client->get('/wp-json/jwt-auth/v1/token/revoke');
    $this->assertEquals(404, $response->getStatusCode());
  }

  /**
   * An app's whole sequence with tokens in the body, sent as JSON: log in,
   * log in again with the refresh token, log out.
   *
   * @throws GuzzleException
   */
  public function testBodyTransportAppSequence(): void {
    $user = $this->createUser();
    $device = 'Chrome on Windows 7f3a';

    $login = $this->post('token', ['username' => $user['username'], 'password' => $user['password'], 'device' => $device, 'token_transport' => 'body'], null, true);
    $this->assertEquals(200, $login['status']);
    $refreshToken = $login['body']['data']['refresh_token'];
    $this->assertNotEmpty($refreshToken);

    for ($i = 0; $i < 3; $i++) {
      $refresh = $this->post('token', ['refresh_token' => $refreshToken, 'device' => $device, 'token_transport' => 'body'], null, true);
      $this->assertEquals(200, $refresh['status']);
      $this->assertEquals(200, $this->validate($refresh['body']['data']['token']));
    }

    $this->assertRevokedResponse($this->post('token/revoke', ['refresh_token' => $refreshToken, 'device' => $device], null, true));

    $this->assertEquals(401, $this->post('token', ['refresh_token' => $refreshToken, 'device' => $device, 'token_transport' => 'body'], null, true)['status']);
    $this->assertEquals(401, $this->validate($refresh['body']['data']['token']));
  }

  /**
   * One user logged in at once in separate sessions, each with its own
   * cookies and device (as separate browsers or an incognito window), in
   * both transports.
   *
   * @throws GuzzleException
   */
  public function testSeparateSessionsDoNotInterfere(): void {
    foreach ([false, true] as $body) {
      $user = $this->createUser();
      $sessions = [];
      foreach (['firefox', 'chrome', 'incognito'] as $device) {
        $sessions[$device] = $this->login($user, $device, $body);
      }

      // Each one refreshes and makes API calls.
      foreach ($sessions as $device => $session) {
        $this->assertSessionWorks($session, $device, $body);
      }

      // Logging in again in one session does not cancel the others.
      $sessions['chrome'] = $this->login($user, 'chrome', $body);
      foreach ($sessions as $device => $session) {
        $this->assertSessionWorks($session, $device, $body);
      }

      // Logging out in one session logs out only that one.
      $params = ['device' => 'firefox'];
      $this->assertRevokedResponse($body
        ? $this->post('token/revoke', $params + ['refresh_token' => $sessions['firefox']['refresh_token']])
        : $this->post('token/revoke', $params, $sessions['firefox']['refresh_token']));
      $this->assertLoggedOut($sessions['firefox'], 'firefox');
      $this->assertSessionWorks($sessions['chrome'], 'chrome', $body);
      $this->assertSessionWorks($sessions['incognito'], 'incognito', $body);
    }
  }

  /**
   * Two tabs of one browser share a device and a refresh token. Refreshing
   * through /token at the same moment works for both, since /token does not
   * rotate the refresh token.
   *
   * @throws GuzzleException
   */
  public function testTabsRefreshingAtOnceThroughToken(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'chrome', true);

    for ($round = 0; $round < 3; $round++) {
      $results = $this->concurrently(array_fill(0, 2, [
        'path' => 'token',
        'params' => ['refresh_token' => $login['refresh_token'], 'device' => 'chrome', 'token_transport' => 'body'],
      ]));
      foreach ($results as $result) {
        $this->assertEquals(200, $result['status']);
        $this->assertEquals(200, $this->validate($result['body']['data']['token']));
      }
    }
    $this->assertEquals(200, $this->bodyRefreshLogin($login['refresh_token'], 'chrome')['status']);
  }

  /**
   * Two tabs sharing a refresh token that refresh through /token/refresh at
   * the same moment: the refresh token is rotated, so only one of the new
   * refresh tokens remains valid, and the other tab has to log in again.
   *
   * @throws GuzzleException
   */
  public function testTabsRefreshingAtOnceThroughRefreshEndpoint(): void {
    $user = $this->createUser();
    $login = $this->login($user, 'chrome', true);

    $results = $this->concurrently(array_fill(0, 2, [
      'path' => 'token/refresh',
      'params' => ['refresh_token' => $login['refresh_token'], 'device' => 'chrome', 'token_transport' => 'body'],
    ]));

    $issued = [];
    foreach ($results as $result) {
      if ($result['status'] === 200) {
        $issued[] = $result['body']['refresh_token'];
      }
      else {
        $this->assertEquals(401, $result['status']);
      }
    }
    $this->assertNotEmpty($issued, 'At least one tab gets a new refresh token.');

    $valid = array_filter($issued, function ($token) {
      return $this->bodyRefreshLogin($token, 'chrome')['status'] === 200;
    });
    $this->assertCount(1, $valid, 'Exactly one of the new refresh tokens remains valid.');
    $this->assertEquals(401, $this->bodyRefreshLogin($login['refresh_token'], 'chrome')['status']);
  }

  // ---------------------------------------------------------------------------

  private function assertRevokedResponse(array $result, string $message = ''): void {
    $this->assertEquals(200, $result['status'], $message);
    $this->assertTrue($result['body']['success'], $message);
    $this->assertEquals('jwt_auth_revoked_token', $result['body']['code'], $message);
    $this->assertCookieExpired($result, $message ?: 'Revoke must expire the refresh_token cookie.');
  }

  /**
   * Asserts that a login's refresh token is refused on both endpoints, in the
   * body and the cookie, and its access token is refused.
   */
  private function assertLoggedOut(array $login, string $device): void {
    $this->assertEquals(401, $this->bodyRefreshLogin($login['refresh_token'], $device)['status'], "Body refresh-token login for $device must be refused.");
    $this->assertEquals(401, $this->cookieRefreshLogin($login['refresh_token'], $device)['status'], "Cookie refresh-token login for $device must be refused.");
    $this->assertEquals(401, $this->post('token/refresh', ['refresh_token' => $login['refresh_token'], 'device' => $device])['status'], "Token refresh for $device must be refused.");
    $this->assertEquals(401, $this->validate($login['token']), "Access token for $device must be refused.");
  }

  /**
   * Asserts that a session refreshes through /token and makes an API call.
   */
  private function assertSessionWorks(array $session, string $device, bool $body): void {
    $result = $body
      ? $this->bodyRefreshLogin($session['refresh_token'], $device)
      : $this->cookieRefreshLogin($session['refresh_token'], $device);
    $this->assertEquals(200, $result['status'], "Session $device must refresh.");
    foreach ([$session['token'], $result['body']['data']['token']] as $token) {
      $response = $this->client->get('/wp-json/wp/v2/users/me', ['headers' => ['Authorization' => "Bearer $token"]]);
      $this->assertEquals(200, $response->getStatusCode(), "Session $device must make API calls.");
    }
  }

  /**
   * Sends requests to the token endpoints at the same moment.
   *
   * @param array $requests List of ['path' => ..., 'params' => ...], sent as JSON.
   * @return array The status code and decoded body of each response, in order.
   */
  private function concurrently(array $requests): array {
    $promises = [];
    foreach ($requests as $request) {
      $promises[] = $this->client->postAsync('/wp-json/jwt-auth/v1/' . $request['path'], [
        'json' => $request['params'],
        'cookies' => new CookieJar(),
      ]);
    }
    $results = [];
    foreach (Utils::unwrap($promises) as $response) {
      $results[] = [
        'status' => $response->getStatusCode(),
        'body' => json_decode((string) $response->getBody(), true),
      ];
    }
    return $results;
  }

}
