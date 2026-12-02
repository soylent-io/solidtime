<?php

declare(strict_types=1);

namespace App\Service\Oidc;

use App\Models\User;
use finfo;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Storage;
use Throwable;

/**
 * Takes over the provider's profile picture as the user's profile photo.
 */
class OidcProfilePhoto
{
    private const int MAX_BYTES = 2 * 1024 * 1024;

    // Synced photos are named after the user and the picture URL, so a changed URL is detected
    // and the user's own uploads (other names) are left alone.
    private const string PATH_PREFIX = 'profile-photos/oidc-';

    private const array BLOCKED_IPV6_RANGES = ['::ffff:0:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48', '2002::/16', '2001::/32', 'fec0::/10'];

    private const array EXTENSIONS = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
        'image/gif' => 'gif',
    ];

    /**
     * Sets the picture as profile photo, unless the user uploaded their own one or it is already set.
     */
    public function sync(User $user, string $url): void
    {
        $current = $user->profile_photo_path;
        if ($current !== null && ! str_starts_with($current, self::PATH_PREFIX)) {
            return;
        }

        $name = self::PATH_PREFIX.$user->getKey().'-'.sha1($url);
        if ($current !== null && str_starts_with($current, $name.'.')) {
            return;
        }

        $photo = $this->download($url);
        if ($photo === null) {
            return;
        }

        // The user may have uploaded a photo meanwhile
        if ($user->fresh()?->profile_photo_path !== $current) {
            return;
        }

        // The photo is optional; storage errors must not fail the login
        try {
            $path = $name.'.'.$photo['extension'];
            $disk = Storage::disk((string) config('filesystems.public'));
            $disk->put($path, $photo['data'], 'public');
            $user->profile_photo_path = $path;
            $user->save();

            if ($current !== null) {
                $disk->delete($current);
            }
        } catch (Throwable $exception) {
            Log::warning('OIDC profile picture could not be stored', ['exception' => $exception::class, 'message' => $exception->getMessage()]);
        }
    }

    /**
     * Downloads an image over HTTPS from a public address only, so the URL can't reach internal services.
     *
     * @return array{data: string, extension: string}|null
     */
    private function download(string $url): ?array
    {
        $host = parse_url($url, PHP_URL_HOST);
        if (parse_url($url, PHP_URL_SCHEME) !== 'https' || ! is_string($host) || $host === '') {
            return null;
        }

        $ips = $this->resolve($host);
        if ($ips === [] || in_array(false, array_map($this->isPublicIp(...), $ips), true)) {
            Log::info('OIDC profile picture skipped: host is not public', ['host' => $host]);

            return null;
        }

        $port = parse_url($url, PHP_URL_PORT) ?? 443;
        $pinnedIp = str_contains($ips[0], ':') ? '['.$ips[0].']' : $ips[0];

        try {
            $response = Http::timeout(5)
                ->withOptions([
                    'allow_redirects' => false,
                    // The size limit counts transferred bytes, so compressed bodies are refused below
                    'decode_content' => false,
                    // Connect to the checked address, not to one a second DNS lookup returns
                    // (an HTTPS proxy from the environment resolves the host itself)
                    'curl' => [CURLOPT_RESOLVE => [$host.':'.$port.':'.$pinnedIp]],
                    // Returning true aborts downloads larger than the limit
                    'progress' => fn (int $total, int $downloaded): bool => max($total, $downloaded) > self::MAX_BYTES,
                ])
                ->get($url);
            $encoding = strtolower($response->header('Content-Encoding'));
            if (! $response->successful() || ($encoding !== '' && $encoding !== 'identity')) {
                return null;
            }
            $data = $response->body();
        } catch (Throwable $exception) {
            Log::info('OIDC profile picture download failed', ['exception' => $exception::class, 'message' => $exception->getMessage()]);

            return null;
        }

        $extension = self::EXTENSIONS[(new finfo(FILEINFO_MIME_TYPE))->buffer($data)] ?? null;
        if ($data === '' || strlen($data) > self::MAX_BYTES || $extension === null) {
            return null;
        }

        return ['data' => $data, 'extension' => $extension];
    }

    /**
     * Globally routable addresses only; also refuses IPv6 prefixes that tunnel to IPv4 (NAT64, 6to4, Teredo)
     * and deprecated site-local addresses.
     */
    private function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false) {
            return false;
        }

        $binary = inet_pton($ip);
        if ($binary === false) {
            return false;
        }
        if (strlen($binary) === 4) {
            return true;
        }

        foreach (self::BLOCKED_IPV6_RANGES as $range) {
            if ($this->isInRange($binary, $range)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param  string  $binary  IPv6 address as returned by inet_pton
     */
    private function isInRange(string $binary, string $range): bool
    {
        [$prefix, $length] = explode('/', $range);
        $prefix = (string) inet_pton($prefix);
        $bytes = intdiv((int) $length, 8);
        $bits = (int) $length % 8;
        if (strncmp($binary, $prefix, $bytes) !== 0) {
            return false;
        }
        $mask = (0xFF << (8 - $bits)) & 0xFF;

        return $bits === 0 || (ord($binary[$bytes]) & $mask) === (ord($prefix[$bytes]) & $mask);
    }

    /**
     * @return list<string>
     */
    protected function resolve(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [$host];
        }

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);

        return array_values(array_filter(array_map(
            fn (array $record): ?string => $record['ip'] ?? $record['ipv6'] ?? null,
            $records === false ? [] : $records
        )));
    }
}
