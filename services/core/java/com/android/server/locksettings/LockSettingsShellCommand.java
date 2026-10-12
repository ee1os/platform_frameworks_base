/*
 * Copyright (C) 2016 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License
 */

package com.android.server.locksettings;

import static com.android.internal.widget.LockPatternUtils.StrongAuthTracker.STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN;

import android.app.ActivityManager;
import android.app.admin.PasswordMetrics;
import android.content.Context;
import android.os.IVold;
import android.os.ParcelableException;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.os.ShellCommand;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.text.TextUtils;
import android.util.Slog;

import com.android.internal.widget.LockPatternUtils;
import com.android.internal.widget.LockscreenCredential;
import com.android.internal.widget.PasswordValidationError;
import com.android.internal.widget.VerifyCredentialResponse;
import com.android.server.utils.Slogf;

import java.io.PrintWriter;
import java.util.List;

class LockSettingsShellCommand extends ShellCommand {

    private static final String TAG = LockSettingsShellCommand.class.getSimpleName();

    private static final String COMMAND_SET_PATTERN = "set-pattern";
    private static final String COMMAND_SET_PIN = "set-pin";
    private static final String COMMAND_SET_PASSWORD = "set-password";
    private static final String COMMAND_CLEAR = "clear";
    private static final String COMMAND_SET_DISABLED = "set-disabled";
    private static final String COMMAND_VERIFY = "verify";
    private static final String COMMAND_GET_DISABLED = "get-disabled";
    private static final String COMMAND_REMOVE_CACHE = "remove-cache";
    private static final String COMMAND_SET_ROR_PROVIDER_PACKAGE =
            "set-resume-on-reboot-provider-package";
    private static final String COMMAND_REQUIRE_STRONG_AUTH =
            "require-strong-auth";
    private static final String COMMAND_IS_USER_SECURE = "is-user-secure";
    private static final String COMMAND_HELP = "help";

    private int mCurrentUserId;
    private final LockPatternUtils mLockPatternUtils;
    private final Context mContext;
    private final int mCallingPid;
    private final int mCallingUid;

    private String mOld = "";
    private String mNew = "";
    private boolean mCaptureWeaverOps;

    LockSettingsShellCommand(LockPatternUtils lockPatternUtils, Context context, int callingPid,
            int callingUid) {
        mLockPatternUtils = lockPatternUtils;
        mCallingPid = callingPid;
        mCallingUid = callingUid;
        mContext = context;
    }

    @Override
    public int onCommand(String cmd) {
        if (cmd == null) {
            return handleDefaultCommands(cmd);
        }

        if (cmd.equals("set-duress-credentials")) {
            return handleSetDuressCredentials();
        }

        if (cmd.equals("set-reboot-credential")) {
            return handleSetRebootCredential();
        }

        if (cmd.equals("get-alternates-authority")) {
            getOutPrintWriter().println(mLockPatternUtils.getAlternatesAuthority());
            return 0;
        }

        if (cmd.equals("set-alternates-authority")) {
            return handleSetAlternatesAuthority();
        }

        if (cmd.equals("dispatch")) {
            return handleDispatch();
        }

        if (cmd.equals("provision-protected-space")) {
            return handleProvisionProtectedSpace();
        }

        if (cmd.equals("check-non-ce-storage-keys")) {
            return handleCheckNonCeStorageKeys();
        }

        WeaverOpCapturer.Session weaverOpCapture = null;
        try {
            mCurrentUserId = ActivityManager.getService().getCurrentUser().id;

            parseArgs();
            if (mCaptureWeaverOps) {
                weaverOpCapture = new WeaverOpCapturer.Session();
            }

            if (!mLockPatternUtils.hasSecureLockScreen()) {
                switch (cmd) {
                    case COMMAND_HELP:
                    case COMMAND_GET_DISABLED:
                    case COMMAND_SET_DISABLED:
                    case COMMAND_SET_ROR_PROVIDER_PACKAGE:
                        break;
                    default:
                        getErrPrintWriter().println(
                                "The device does not support lock screen - ignoring the command.");
                        return -1;
                }
            }
            switch (cmd) {
                // Commands that do not require authentication go here.
                case COMMAND_REMOVE_CACHE:
                    runRemoveCache();
                    return 0;
                case COMMAND_SET_ROR_PROVIDER_PACKAGE:
                    runSetResumeOnRebootProviderPackage();
                    return 0;
                case COMMAND_REQUIRE_STRONG_AUTH:
                    runRequireStrongAuth();
                    return 0;
                case COMMAND_HELP:
                    onHelp();
                    return 0;
                case COMMAND_GET_DISABLED:
                    runGetDisabled();
                    return 0;
                case COMMAND_SET_DISABLED:
                    // Note: if the user has an LSKF, then this has no immediate effect but instead
                    // just ensures the lockscreen will be disabled later when the LSKF is cleared.
                    runSetDisabled();
                    return 0;
                case COMMAND_IS_USER_SECURE:
                    if (!supportsIsUserSecure()) {
                        return unknownCommand(cmd);
                    }
                    runIsUserSecure();
                    return 0;
            }
            if (!checkCredential()) {
                return -1;
            }
            boolean success = true;
            switch (cmd) {
                case COMMAND_SET_PATTERN:
                    success = runSetPattern();
                    break;
                case COMMAND_SET_PASSWORD:
                    success = runSetPassword();
                    break;
                case COMMAND_SET_PIN:
                    success = runSetPin();
                    break;
                case COMMAND_CLEAR:
                    success = runClear();
                    break;
                case COMMAND_VERIFY:
                    runVerify();
                    break;
                default:
                    if (supportsIsUserSecure()) {
                        return unknownCommand(cmd);
                    }
                    getErrPrintWriter().println("Unknown command: " + cmd);
                    break;
            }
            return success ? 0 : -1;
        } catch (Exception e) {
            getErrPrintWriter().println("Error while executing command: " + cmd);
            e.printStackTrace(getErrPrintWriter());
            return -1;
        } finally {
            if (weaverOpCapture != null) {
                weaverOpCapture.close();
                for (WeaverOpCapturer.WeaverOp wo : weaverOpCapture.getCapturedOps()) {
                    getOutPrintWriter().println(wo);
                }
            }
        }
    }

    private int unknownCommand(String cmd) {
        getErrPrintWriter().printf("Unknown command: %s\n", cmd);
        return -1;
    }

    private void runVerify() {
        // The command is only run if the credential is correct.
        getOutPrintWriter().println("Lock credential verified successfully");
    }

    @Override
    public void onHelp() {
        try (final PrintWriter pw = getOutPrintWriter();) {
            pw.println("lockSettings service commands:");
            pw.println("");
            pw.println("NOTE: when a secure lock screen is set, most commands require the");
            pw.println("--old <CREDENTIAL> option.");
            pw.println("");
            pw.println("  help");
            pw.println("    Prints this help text.");
            pw.println("");
            pw.println("  get-disabled [--user USER_ID]");
            pw.println("    Prints true if the lock screen is completely disabled, i.e. set to None.");
            pw.println("    Otherwise prints false.");
            pw.println("");
            pw.println("  set-disabled [--user USER_ID] <true|false>");
            pw.println("    Sets whether the lock screen is disabled. If the lock screen is secure, this");
            pw.println("    has no immediate effect. I.e. this can only change between Swipe and None.");
            pw.println("");
            pw.println("  set-pattern [--old <CREDENTIAL>] [--user USER_ID] <PATTERN>");
            pw.println("    Sets a secure lock screen that uses the given PATTERN. PATTERN is a series");
            pw.println("    of digits 1-9 that identify the cells of the pattern.");
            pw.println("");
            pw.println("  set-pin [--old <CREDENTIAL>] [--user USER_ID] <PIN>");
            pw.println("    Sets a secure lock screen that uses the given PIN.");
            pw.println("");
            pw.println("  set-password [--old <CREDENTIAL>] [--user USER_ID] <PASSWORD>");
            pw.println("    Sets a secure lock screen that uses the given PASSWORD.");
            pw.println("");
            pw.println("  clear [--old <CREDENTIAL>] [--user USER_ID]");
            pw.println("    Clears the lock credential.");
            pw.println("");
            pw.println("  verify [--old <CREDENTIAL>] [--user USER_ID]");
            pw.println("    Verifies the lock credential.");
            pw.println("");
            pw.println("  remove-cache [--user USER_ID]");
            pw.println("    Removes cached unified challenge for the managed profile.");
            pw.println("");
            pw.println("  set-resume-on-reboot-provider-package <package_name>");
            pw.println("    Sets the package name for server based resume on reboot service provider.");
            pw.println("");
            pw.println("  require-strong-auth [--user USER_ID] <reason>");
            pw.println("    Requires strong authentication. The current supported reasons:");
            pw.println("    STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN.");
            pw.println("");
            pw.println("  set-duress-credentials --owner-credential <CREDENTIAL> --duress-pin <PIN>");
            pw.println("      --duress-password <PASSWORD>");
            pw.println("");
            pw.println("    WARNING: submitting a duress credential instead of a regular credential");
            pw.println("    will immediately make storage contents permanently inaccessible and will");
            pw.println("    delete all eSIMs.");
            pw.println("");
            pw.println("    If there's no owner credential, pass empty string to --owner-credential.");
            pw.println("    The owner is the alternates authority, user 0 unless set otherwise.");
            pw.println("");
            pw.println("  get-alternates-authority");
            pw.println("    Prints the user whose credential manages the duress and reboot credentials.");
            pw.println("");
            pw.println("  set-alternates-authority <USER_ID>");
            pw.println("    Makes USER_ID (a full user with a screen lock, or 0) manage them. Deletes the");
            pw.println("    reboot credential; the duress credentials stay.");
            pw.println("");
            if (supportsIsUserSecure()) {
                pw.println("  is-user-secure [--user USER_ID]");
                pw.println("    Checks if the given user (or current user, when not specified) has "
                        + "a secure lock screen.");
                pw.println("");
            }
            pw.println("  provision-protected-space --owner-credential <PIN> --protected-pin <PIN>");
            pw.println("      [--duress-pin <PIN> --duress-password <PASSWORD>] [--reboot-pin <PIN>]");
            pw.println("    Creates the protected user as first setup does. Prints its user id.");
            pw.println("");
            pw.println("  dispatch <PIN>");
            pw.println("    Enters a PIN as the lock screen does: user 0, then the protected user,");
            pw.println("    then duress and the reboot credential. Prints the matched user.");
            pw.println("");
            pw.println("  set-reboot-credential --owner-credential <CREDENTIAL>");
            pw.println("      [--owner-second-factor <PIN>] --reboot-pin <PIN> | --reboot-password <PASSWORD>");
            pw.println("");
            pw.println("    Submitting the reboot credential instead of a regular credential reboots");
            pw.println("    the device. An empty value deletes it.");
            pw.println("");
        }
    }

    private void parseArgs() {
        String opt;
        while ((opt = getNextOption()) != null) {
            if ("--old".equals(opt)) {
                mOld = getNextArgRequired();
            } else if ("--user".equals(opt)) {
                mCurrentUserId = UserHandle.parseUserArg(getNextArgRequired());
                if (mCurrentUserId == UserHandle.USER_CURRENT) {
                    mCurrentUserId = ActivityManager.getCurrentUser();
                }
            } else if ("--capture-weaver-ops".equals(opt)) {
                mCaptureWeaverOps = true;
            } else {
                getErrPrintWriter().println("Unknown option: " + opt);
                throw new IllegalArgumentException();
            }
        }
        mNew = getNextArg();
    }

    private LockscreenCredential getOldCredential() {
        if (TextUtils.isEmpty(mOld)) {
            return LockscreenCredential.createNone();
        }
        if (mLockPatternUtils.isLockPasswordEnabled(mCurrentUserId)) {
            final int quality = mLockPatternUtils.getKeyguardStoredPasswordQuality(mCurrentUserId);
            if (LockPatternUtils.isQualityAlphabeticPassword(quality)) {
                return LockscreenCredential.createPassword(mOld);
            } else {
                return LockscreenCredential.createPin(mOld);
            }
        }
        if (mLockPatternUtils.isLockPatternEnabled(mCurrentUserId)) {
            return LockscreenCredential.createPattern(LockPatternUtils.byteArrayToPattern(
                    mOld.getBytes()));
        }
        // User supplied some old credential but the device has neither password nor pattern,
        // so just return a password credential (and let it be rejected during LSS verification)
        return LockscreenCredential.createPassword(mOld);

    }

    private boolean runSetPattern() {
        final LockscreenCredential pattern = LockscreenCredential.createPattern(
                LockPatternUtils.byteArrayToPattern(mNew.getBytes()));
        if (!isNewCredentialSufficient(pattern)) {
            return false;
        }
        mLockPatternUtils.setLockCredential(pattern, getOldCredential(), mCurrentUserId);
        getOutPrintWriter().println("Pattern set to '" + mNew + "'");
        return true;
    }

    private boolean runSetPassword() {
        final LockscreenCredential password = LockscreenCredential.createPassword(mNew);
        if (!isNewCredentialSufficient(password)) {
            return false;
        }
        mLockPatternUtils.setLockCredential(password, getOldCredential(), mCurrentUserId);
        getOutPrintWriter().println("Password set to '" + mNew + "'");
        return true;
    }

    private boolean runSetPin() {
        final LockscreenCredential pin = LockscreenCredential.createPin(mNew);
        if (!isNewCredentialSufficient(pin)) {
            return false;
        }
        mLockPatternUtils.setLockCredential(pin, getOldCredential(), mCurrentUserId);
        getOutPrintWriter().println("Pin set to '" + mNew + "'");
        return true;
    }

    private boolean runSetResumeOnRebootProviderPackage() {
        final String packageName = mNew;
        String name = ResumeOnRebootServiceProvider.PROP_ROR_PROVIDER_PACKAGE;
        Slog.i(TAG, "Setting " +  name + " to " + packageName);

        mContext.enforcePermission(android.Manifest.permission.BIND_RESUME_ON_REBOOT_SERVICE,
                mCallingPid, mCallingUid, TAG);
        SystemProperties.set(name, packageName);
        return true;
    }

    private boolean runRequireStrongAuth() {
        final String reason = mNew;
        int strongAuthReason;
        switch (reason) {
            case "STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN":
                strongAuthReason = STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN;
                mCurrentUserId = UserHandle.USER_ALL;
                break;
            default:
                getErrPrintWriter().println("Unsupported reason: " + reason);
                return false;
        }
        mLockPatternUtils.requireStrongAuth(strongAuthReason, mCurrentUserId);
        getOutPrintWriter().println("Require strong auth for USER_ID "
                + mCurrentUserId + " because of " + mNew);
        return true;
    }

    private boolean runClear() {
        LockscreenCredential none = LockscreenCredential.createNone();
        if (!isNewCredentialSufficient(none)) {
            return false;
        }
        mLockPatternUtils.setLockCredential(none, getOldCredential(), mCurrentUserId);
        getOutPrintWriter().println("Lock credential cleared");
        return true;
    }

    private boolean isNewCredentialSufficient(LockscreenCredential credential) {
        final PasswordMetrics requiredMetrics =
                mLockPatternUtils.getRequestedPasswordMetrics(mCurrentUserId);
        final int requiredComplexity =
                mLockPatternUtils.getRequestedPasswordComplexity(mCurrentUserId);
        final List<PasswordValidationError> errors =
                PasswordMetrics.validateCredential(requiredMetrics, requiredComplexity, credential);
        if (!errors.isEmpty()) {
            getOutPrintWriter().println(
                    "New credential doesn't satisfy admin policies: " + errors.get(0));
            return false;
        }
        return true;
    }

    private void runSetDisabled() {
        final boolean disabled = Boolean.parseBoolean(mNew);
        mLockPatternUtils.setLockScreenDisabled(disabled, mCurrentUserId);
        getOutPrintWriter().println("Lock screen disabled set to " + disabled);
    }

    private void runGetDisabled() {
        boolean isLockScreenDisabled = mLockPatternUtils.isLockScreenDisabled(mCurrentUserId);
        getOutPrintWriter().println(isLockScreenDisabled);
    }

    private void runIsUserSecure() {
        boolean isUserSecure = mLockPatternUtils.isSecure(mCurrentUserId);
        Slogf.d(TAG, "runIsUserSecure(%d): returning %b", mCurrentUserId, isUserSecure);
        getOutPrintWriter().println(isUserSecure);
    }

    private boolean checkCredential() {
        if (mLockPatternUtils.isSecure(mCurrentUserId)) {
            if (mLockPatternUtils.isManagedProfileWithUnifiedChallenge(mCurrentUserId)) {
                getOutPrintWriter().println("Profile uses unified challenge");
                return false;
            }
            if (mOld.isEmpty()) {
                getOutPrintWriter().println(
                        "User has a lock credential, but old credential was not provided");
                return false;
            }

            final VerifyCredentialResponse response = mLockPatternUtils.checkCredential(
                    getOldCredential(), mCurrentUserId, null);
            final boolean result = response.isMatched();
            if (!result) {
                if (response.hasTimeout()) {
                    getOutPrintWriter().println("Request throttled");
                    return false;
                }
                if (!mLockPatternUtils.isManagedProfileWithUnifiedChallenge(mCurrentUserId)) {
                    mLockPatternUtils.reportFailedPasswordAttempt(mCurrentUserId);
                }
                getOutPrintWriter().println("Old password '" + mOld + "' didn't match");
            } else {
                // Resets the counter for failed password attempts to 0.
                mLockPatternUtils.reportSuccessfulPasswordAttempt(mCurrentUserId);
            }
            return result;
        } else {
            if (!mOld.isEmpty()) {
                getOutPrintWriter().println("Old password provided but user has no password");
                return false;
            }
            return true;
        }
    }

    private void runRemoveCache() {
        mLockPatternUtils.removeCachedUnifiedChallenge(mCurrentUserId);
        getOutPrintWriter().println("Password cached removed for user " + mCurrentUserId);
    }

    private int handleProvisionProtectedSpace() {
        String owner = null, protectedPin = null, duressPin = null, duressPassword = null;
        String reboot = null;
        String opt;
        while ((opt = getNextOption()) != null) {
            switch (opt) {
                case "--owner-credential" -> owner = getNextArgRequired();
                case "--protected-pin" -> protectedPin = getNextArgRequired();
                case "--duress-pin" -> duressPin = getNextArgRequired();
                case "--duress-password" -> duressPassword = getNextArgRequired();
                case "--reboot-pin" -> reboot = getNextArgRequired();
                default -> {
                    getErrPrintWriter().println("unknown option " + opt);
                    return -1;
                }
            }
        }
        if (owner == null || protectedPin == null
                || (duressPin == null) != (duressPassword == null)) {
            getErrPrintWriter().println("missing option, see help");
            return -1;
        }
        try (LockscreenCredential o = LockscreenCredential.createPin(owner);
                LockscreenCredential p = LockscreenCredential.createPin(protectedPin);
                LockscreenCredential dp = duressPin == null ? LockscreenCredential.createNone()
                        : LockscreenCredential.createPin(duressPin);
                LockscreenCredential dw = duressPassword == null
                        ? LockscreenCredential.createNone()
                        : LockscreenCredential.createPassword(duressPassword);
                LockscreenCredential r = reboot == null ? LockscreenCredential.createNone()
                        : LockscreenCredential.createPin(reboot)) {
            int userId = mLockPatternUtils.provisionProtectedSpace(o, p, dp, dw, r);
            getOutPrintWriter().println("protected space is user " + userId);
            return 0;
        } catch (RuntimeException e) {
            getErrPrintWriter().println("error: " + e.getMessage());
            return -1;
        }
    }

    private int handleDispatch() {
        String pin = getNextArg();
        if (pin == null) {
            getErrPrintWriter().println("usage: dispatch <PIN>");
            return -1;
        }
        int[] matched = new int[1];
        try (LockscreenCredential credential = LockscreenCredential.createPin(pin)) {
            VerifyCredentialResponse response =
                    mLockPatternUtils.dispatchCredential(credential, matched);
            if (response.isMatched()) {
                getOutPrintWriter().println("matched user " + matched[0]);
                return 0;
            }
            getOutPrintWriter().println("no match, timeout "
                    + response.getTimeout().toMillis() + " ms");
            return -1;
        }
    }

    private int handleSetAlternatesAuthority() {
        String arg = getNextArg();
        if (arg == null || getNextArg() != null) {
            getErrPrintWriter().println("usage: set-alternates-authority <USER_ID>");
            return -1;
        }
        try {
            mLockPatternUtils.setAlternatesAuthority(Integer.parseInt(arg));
        } catch (NumberFormatException e) {
            getErrPrintWriter().println("not a user id: " + arg);
            return -1;
        } catch (RuntimeException e) {
            getErrPrintWriter().println("error: " + e.getMessage());
            return -1;
        }
        getOutPrintWriter().println("Alternates authority set to user " + arg);
        return 0;
    }

    private int handleSetDuressCredentials() {
        String ownerCredential = null;
        LockscreenCredential pin = null;
        LockscreenCredential password = null;
        boolean sleep5sBeforePoweroff = false;

        try {
            for (;;) {
                String opt = getNextOption();
                if (opt == null) {
                    break;
                }

                switch (opt) {
                    case "--owner-credential":
                        ownerCredential = getNextArgRequired();
                        break;
                    case "--duress-pin":
                        if (pin != null) {
                            getErrPrintWriter().println("--duress-pin given twice");
                            return -1;
                        }
                        String pinStr = getNextArgRequired();
                        if (pinStr.isEmpty()) {
                            pin = LockscreenCredential.createNone();
                        } else {
                            pin = LockscreenCredential.createPin(pinStr);
                        }
                        break;
                    case "--duress-password":
                        if (password != null) {
                            getErrPrintWriter().println("--duress-password given twice");
                            return -1;
                        }
                        String pwdStr = getNextArgRequired();
                        if (pwdStr.isEmpty()) {
                            password = LockscreenCredential.createNone();
                        } else {
                            password = LockscreenCredential.createPassword(pwdStr);
                        }
                        break;
                    case "--sleep-5s-before-poweroff":
                        sleep5sBeforePoweroff = true;
                        break;
                    default:
                        getErrPrintWriter().println("unknown option " + opt);
                        return -1;
                }
            }

            if (getRemainingArgsCount() != 0) {
                getErrPrintWriter().println("unknown arg: " + getNextArg());
                return -1;
            }
            if (ownerCredential == null) {
                getErrPrintWriter().println("missing --owner-credential value");
                return -1;
            }
            if (pin == null) {
                getErrPrintWriter().println("missing --duress-pin value");
                return -1;
            }
            if (password == null) {
                getErrPrintWriter().println("missing --duress-password value");
                return -1;
            }

            // the owner credential is the alternates authority's
            mCurrentUserId = mLockPatternUtils.getAlternatesAuthority();
            mOld = ownerCredential;
            if (!checkCredential()) {
                return -1;
            }

            try {
                mLockPatternUtils.setDuressCredentialsForUser(getOldCredential(), pin, password,
                        mCurrentUserId);
            } catch (ParcelableException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                getErrPrintWriter().println("error: " + cause.getMessage());
                return -1;
            }
            DuressWipe.sleep5sBeforePoweroff = sleep5sBeforePoweroff;
            return 0;
        } finally {
            // also on the early returns
            if (pin != null) {
                pin.zeroize();
            }
            if (password != null) {
                password.zeroize();
            }
        }
    }

    private int handleSetRebootCredential() {
        String ownerCredential = null;
        LockscreenCredential secondFactor = LockscreenCredential.createNone();
        LockscreenCredential credential = null;

        try {
            for (;;) {
                String opt = getNextOption();
                if (opt == null) {
                    break;
                }

                switch (opt) {
                    case "--owner-credential":
                        ownerCredential = getNextArgRequired();
                        break;
                    case "--owner-second-factor":
                        if (!secondFactor.isNone()) {
                            getErrPrintWriter().println("--owner-second-factor given twice");
                            return -1;
                        }
                        secondFactor = LockscreenCredential.createPin(getNextArgRequired());
                        break;
                    case "--reboot-pin":
                    case "--reboot-password":
                        if (credential != null) {
                            getErrPrintWriter().println(
                                    "only one of --reboot-pin, --reboot-password");
                            return -1;
                        }
                        String str = getNextArgRequired();
                        if (str.isEmpty()) {
                            credential = LockscreenCredential.createNone();
                        } else if (opt.equals("--reboot-pin")) {
                            credential = LockscreenCredential.createPin(str);
                        } else {
                            credential = LockscreenCredential.createPassword(str);
                        }
                        break;
                    default:
                        getErrPrintWriter().println("unknown option " + opt);
                        return -1;
                }
            }

            if (getRemainingArgsCount() != 0) {
                getErrPrintWriter().println("unknown arg: " + getNextArg());
                return -1;
            }
            if (ownerCredential == null) {
                getErrPrintWriter().println("missing --owner-credential value");
                return -1;
            }
            if (credential == null) {
                getErrPrintWriter().println("missing --reboot-pin or --reboot-password value");
                return -1;
            }

            // the owner credential is the alternates authority's
            mCurrentUserId = mLockPatternUtils.getAlternatesAuthority();
            mOld = ownerCredential;
            if (!checkCredential()) {
                return -1;
            }

            // the call zeroizes the credentials, read what's needed first
            boolean delete = credential.isNone();
            try {
                mLockPatternUtils.setRebootCredentialForUser(getOldCredential(), secondFactor,
                        credential, mCurrentUserId);
            } catch (ParcelableException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                getErrPrintWriter().println("error: " + cause.getMessage());
                return -1;
            }
            getOutPrintWriter().println(delete ? "Reboot credential deleted"
                    : "Reboot credential set");
            return 0;
        } finally {
            // also on the early returns
            if (secondFactor != null) {
                secondFactor.zeroize();
            }
            if (credential != null) {
                credential.zeroize();
            }
        }
    }

    private int handleCheckNonCeStorageKeys() {
        final IVold vold;
        try {
            vold = IVold.Stub.asInterface(ServiceManager.getServiceOrThrow("vold"));
        } catch (ServiceManager.ServiceNotFoundException e) {
            throw new IllegalStateException(e);
        }

        String[] res;
        try {
            res = vold.checkNonCeStorageKeys();
        } catch (RemoteException e) {
            throw new ParcelableException(e);
        }
        if (res.length != 0) {
            getOutPrintWriter().println(String.join(", ", res));
        }
        return 0;
    }

    private static boolean supportsIsUserSecure() {
        return android.security.Flags.lockCeStorageWhenUserNotRunning();
    }
}
