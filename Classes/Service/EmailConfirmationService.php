<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Closure;
use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Psr\Log\LoggerInterface;
use Symfony\Component\Mime\Email;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Mail\MailerInterface;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function bin2hex;
use function hash;
use function hash_equals;
use function hash_hkdf;
use function hash_hmac;
use function is_array;
use function is_int;
use function is_numeric;
use function is_string;
use function preg_match;
use function preg_replace;
use function random_bytes;
use function random_int;
use function sprintf;
use function str_pad;
use function time;

use const STR_PAD_LEFT;

/**
 * Confirms the setup of a second factor with a code sent to the email address
 * of the backend user account.
 *
 * The state lives in the backend user session: the HMAC of the code, the number
 * of wrong entries, a session nonce for the forms and the end of a confirmation.
 * The limits on mails and wrong entries are counted per user in
 * tx_nrpasskeysbe_rate_limit, so a new session does not reset them.
 *
 * @internal
 */
final readonly class EmailConfirmationService
{
    public const SESSION_KEY = 'nr_passkeys_be_email_confirmation';

    /** Seconds a mailed code can be entered. */
    private const CODE_LIFETIME = 600;

    /** Seconds a confirmed session may set up second factors. */
    private const CONFIRMATION_LIFETIME = 900;

    private const ENTRIES_PER_CODE = 5;

    private const MAIL_INTERVAL = 60;

    private const MAILS_PER_HOUR = 5;

    private const ENTRIES_PER_HOUR = 10;

    private const HOUR = 3600;

    /** @param Closure(): MailerInterface $mailer */
    public function __construct(
        private ExtensionConfigurationService $configService,
        private DatabaseRateLimitStore $limits,
        private ConnectionPool $connections,
        private LanguageServiceFactory $languages,
        private Closure $mailer,
        private LoggerInterface $logger,
    ) {}

    public function isRequired(): bool
    {
        return $this->configService
            ->getConfiguration()
            ->isMfaSetupEmailConfirmation();
    }

    public function isConfirmed(BackendUserAuthentication $user): bool
    {
        $state = $this->state($user);

        return ($state['confirmedUid'] ?? null) === $this->uid($user) && is_int($state['confirmedUntil'] ?? null) && $state['confirmedUntil'] > time();
    }

    /** Whether a mailed code is waiting for its entry. */
    public function hasPendingCode(BackendUserAuthentication $user): bool
    {
        $state = $this->state($user);

        return is_string($state['hmac'] ?? null) && ($state['uid'] ?? null) === $this->uid($user) && is_int($state['expires'] ?? null) && $state['expires'] > time();
    }

    /** The nonce the forms of the session carry; created on first use. */
    public function nonce(BackendUserAuthentication $user): string
    {
        $state = $this->state($user);
        $nonce = $state['nonce'] ?? null;

        if (!is_string($nonce) || $nonce === '') {
            $nonce          = bin2hex(random_bytes(16));
            $state['nonce'] = $nonce;
            $this->save($user, $state);
        }

        return $nonce;
    }

    public function isNonce(BackendUserAuthentication $user, string $submitted): bool
    {
        $nonce = $this->state($user)['nonce'] ?? null;

        return is_string($nonce) && $nonce !== '' && hash_equals($nonce, $submitted);
    }

    /**
     * Mails a new code to the address the account has now.
     *
     * @throws EmailConfirmationException
     */
    public function sendCode(BackendUserAuthentication $user): void
    {
        $uid = $this->uid($user);
        $row = $this->connections
            ->getConnectionForTable('be_users')
            ->select(
                ['email', 'lang'],
                'be_users',
                ['uid' => $uid, 'deleted' => 0, 'disable' => 0],
            )
            ->fetchAssociative();
        $address = is_array($row) ? $row['email'] ?? null : null;

        if (!is_string($address) || !GeneralUtility::validEmail($address)) {
            $this->logger->warning('Email confirmation has no valid recipient', ['be_user_uid' => $uid]);

            throw new EmailConfirmationException(EmailConfirmationFailure::NoAddress);
        }

        $this->charge('mail-interval', $uid, self::MAIL_INTERVAL, 1, EmailConfirmationFailure::TooManyMails);
        $this->charge('mail-hour', $uid, self::HOUR, self::MAILS_PER_HOUR, EmailConfirmationFailure::TooManyMails);

        $code    = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $expires = time() + self::CODE_LIFETIME;

        try {
            $this->mail($address, is_string($row['lang'] ?? null) ? $row['lang'] : '', $code);
        } catch (Throwable $error) {
            $this->logger->warning(
                'Email confirmation code could not be sent',
                ['be_user_uid' => $uid, 'exceptionType' => $error::class],
            );

            throw new EmailConfirmationException(EmailConfirmationFailure::MailNotSent);
        }

        $state = $this->state($user);
        $this->save(
            $user,
            [...$state, 'uid' => $uid, 'hmac' => $this->digest($uid, $expires, $code), 'expires' => $expires],
        );
        $this->logger->info('Email confirmation code sent', ['be_user_uid' => $uid]);
    }

    /**
     * Checks an entered code and, when it is right, confirms the session.
     *
     * @throws EmailConfirmationException
     */
    public function verifyCode(BackendUserAuthentication $user, string $entered): void
    {
        $uid   = $this->uid($user);
        $state = $this->state($user);

        if (!is_string($state['hmac'] ?? null) || ($state['uid'] ?? null) !== $uid) {
            throw new EmailConfirmationException(EmailConfirmationFailure::NoCode);
        }

        $expires = $state['expires'] ?? null;

        if (!is_int($expires) || $expires <= time()) {
            $this->save($user, $this->withoutCode($state));

            throw new EmailConfirmationException(EmailConfirmationFailure::CodeExpired);
        }

        // Every entry is charged before the code is compared, atomically in the
        // database, so parallel requests cannot try more codes than the limits
        // allow. The count per code lives there too, not in the session, where
        // parallel requests would each read the same old value.
        $this->charge('entries', $uid, self::HOUR, self::ENTRIES_PER_HOUR, EmailConfirmationFailure::TooManyAttempts);

        $codeKey = $this->key('code-entries|' . $state['hmac'], $uid);

        if (!$this->limits->increment($codeKey, $this->group($uid), self::CODE_LIFETIME, self::ENTRIES_PER_CODE)) {
            $this->save($user, $this->withoutCode($state));
            $this->logger->warning('Email confirmation code was void after too many entries', ['be_user_uid' => $uid]);

            throw new EmailConfirmationException(EmailConfirmationFailure::CodeVoided);
        }

        $code = preg_replace('/\s+/', '', $entered) ?? '';

        if (preg_match('/^\d{6}$/', $code) === 1 && hash_equals($state['hmac'], $this->digest($uid, $expires, $code))) {
            $this->limits->forget($codeKey);
            $this->save(
                $user,
                [
                    ...$this->withoutCode($state),
                    'confirmedUid'   => $uid,
                    'confirmedUntil' => time() + self::CONFIRMATION_LIFETIME,
                ],
            );
            $this->logger->info('Email confirmation succeeded', ['be_user_uid' => $uid]);

            return;
        }

        $this->logger->warning('Email confirmation code was wrong', ['be_user_uid' => $uid]);

        if ($this->limits->count($codeKey) >= self::ENTRIES_PER_CODE) {
            $this->save($user, $this->withoutCode($state));

            throw new EmailConfirmationException(EmailConfirmationFailure::CodeVoided);
        }

        throw new EmailConfirmationException(EmailConfirmationFailure::WrongCode);
    }

    /**
     * Counts one use of a limit; refuses when the limit is reached.
     *
     * @throws EmailConfirmationException
     */
    private function charge(string $kind, int $uid, int $window, int $limit, EmailConfirmationFailure $failure): void
    {
        $key = $this->key($kind, $uid);

        if (!$this->limits->increment($key, $this->group($uid), $window, $limit)) {
            $this->logger->warning('Email confirmation is rate limited', ['be_user_uid' => $uid, 'limit' => $kind]);

            throw new EmailConfirmationException($failure, $this->limits->secondsUntilExpiry($key));
        }
    }

    private function group(int $uid): string
    {
        return hash('sha256', 'nr_passkeys_be_email_confirmation|' . $uid);
    }

    private function key(string $kind, int $uid): string
    {
        return hash('sha256', 'nr_passkeys_be_email_confirmation|' . $kind . '|' . $uid);
    }

    private function digest(int $uid, int $expires, string $code): string
    {
        $key = hash_hkdf('sha256', $this->configService->getEncryptionKey(), 32, 'nr_passkeys_be_email_confirmation');

        return hash_hmac('sha256', $uid . '|' . $expires . '|' . $code, $key);
    }

    private function mail(string $address, string $locale, string $code): void
    {
        $language = $this->languages->create($locale !== '' ? $locale : 'en');
        $settings = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        $system   = is_array($settings) ? $settings['SYS'] ?? null : null;
        $siteName = is_array($system) ? $system['sitename'] ?? '' : '';
        $siteName = is_string($siteName) && $siteName !== '' ? $siteName : 'TYPO3';
        $prefix   = 'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:emailConfirmation.email.';
        $message  = (new Email())
            ->to($address)
            ->subject($language->sL($prefix . 'subject'))
            ->text(
                sprintf($language->sL($prefix . 'body'), $siteName, $code, self::CODE_LIFETIME / 60),
            );

        ($this->mailer)()->send($message);
    }

    /**
     * @return array<string, mixed>
     */
    private function state(BackendUserAuthentication $user): array
    {
        $state = $user->getSessionData(self::SESSION_KEY);

        /** @var array<string, mixed> $result */
        $result = is_array($state) ? $state : [];

        return $result;
    }

    /**
     * @param array<string, mixed> $state
     *
     * @return array<string, mixed>
     */
    private function withoutCode(array $state): array
    {
        unset($state['hmac']);

        return $state;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function save(BackendUserAuthentication $user, array $state): void
    {
        $user->setAndSaveSessionData(self::SESSION_KEY, $state);
    }

    private function uid(BackendUserAuthentication $user): int
    {
        $uid = is_array($user->user) ? $user->user['uid'] ?? null : null;

        return is_numeric($uid) ? (int) $uid : 0;
    }
}
