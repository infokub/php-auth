<?php
declare(strict_types=1);

namespace Infokub\Auth;

use Infokub\Http\Client;

/** Remplace SKOAuth. Ne fait plus sa propre requête cURL : délègue à Infokub\Http\Client. */
final class OAuthClient
{
    public function __construct(
        private readonly string $authorizeUrl,
        private readonly string $clientId,
        private readonly string $clientSecret,
    ) {
    }

    public function authorizeAddress(string $redirectUri, string $scope, ?string $state = null): string
    {
        $params = [
            'client_id' => $this->clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => $scope,
            'state' => $state,
        ];

        return $this->authorizeUrl . '?' . http_build_query($params, '', '&amp;');
    }

    public function exchangeCode(string $tokenUrl, string $code, ?string $redirectUri = null, bool $asFormData = true): string|false
    {
        $data = [
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'code' => $code,
            'grant_type' => 'authorization_code',
            'redirect_uri' => $redirectUri,
        ];

        return $this->post($tokenUrl, $data, $asFormData);
    }

    public function clientCredentials(string $tokenUrl): string|false
    {
        $data = [
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'grant_type' => 'client_credentials',
        ];

        return $this->post($tokenUrl, $data);
    }

    public function refreshToken(string $tokenUrl, string $refreshToken): string|false
    {
        $data = [
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'refresh_token' => $refreshToken,
            'grant_type' => 'refresh_token',
        ];

        return $this->post($tokenUrl, $data);
    }

    private function post(string $url, array $data, bool $asFormData = true): string|false
    {
        $client = new Client($url);
        $client->post($data);

        // NOTE: comportement identique à SKOAuth::post() d'origine, où le header
        // form-urlencoded n'était ajouté QUE si $formdata était false — ce qui est
        // contre-intuitif (le nom suggère l'inverse). Je n'ai pas corrigé, faute
        // de savoir si une API tierce dépend précisément de ce comportement.
        if (!$asFormData) {
            $client->setHeader('Content-type', 'application/x-www-form-urlencoded');
        }

        return $client->send();
    }
}
