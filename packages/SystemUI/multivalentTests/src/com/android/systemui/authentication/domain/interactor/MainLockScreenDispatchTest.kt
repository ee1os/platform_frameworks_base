package com.android.systemui.authentication.domain.interactor

import android.os.UserHandle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import com.android.systemui.SysuiTestCase
import com.android.systemui.authentication.data.repository.FakeAuthenticationRepository
import com.android.systemui.authentication.data.repository.fakeAuthenticationRepository
import com.android.systemui.authentication.shared.model.AuthenticationMethodModel.Pattern
import com.android.systemui.authentication.shared.model.AuthenticationMethodModel.Pin
import com.android.systemui.authentication.shared.model.AuthenticationResult
import com.android.systemui.authentication.shared.model.AuthenticationResultModel
import com.android.systemui.kosmos.collectLastValue
import com.android.systemui.kosmos.runCurrent
import com.android.systemui.kosmos.runTest
import com.android.systemui.testKosmos
import com.google.common.truth.Truth.assertThat
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** User 0's lock screen also opens the protected user (AuthenticationInteractor#dispatch). */
@SmallTest
@RunWith(AndroidJUnit4::class)
class MainLockScreenDispatchTest : SysuiTestCase() {

    private val kosmos = testKosmos()
    private val underTest = kosmos.authenticationInteractor
    private val repository = kosmos.fakeAuthenticationRepository

    private val onAuthenticationResult by kosmos.collectLastValue(underTest.onAuthenticationResult)
    private val failedAuthenticationAttempts by
        kosmos.collectLastValue(underTest.failedAuthenticationAttempts)

    @Before
    fun setUp() {
        repository.setAuthenticationMethod(Pin)
        kosmos.runCurrent()
    }

    private fun dispatchAnswers(
        isSuccessful: Boolean,
        userId: Int = UserHandle.USER_SYSTEM,
        lockout: Duration = Duration.ZERO,
    ) {
        repository.dispatchResult = {
            AuthenticationResultModel(
                isSuccessful = isSuccessful,
                lockoutDuration = lockout,
                userId = userId,
            )
        }
    }

    @Test
    fun protectedUserMatched_succeedsWithoutUnlockingUser0() =
        kosmos.runTest {
            dispatchAnswers(isSuccessful = true, userId = PROTECTED_USER)

            assertThat(underTest.authenticate(FakeAuthenticationRepository.DEFAULT_PIN))
                .isEqualTo(AuthenticationResult.SUCCEEDED)

            assertThat(repository.dispatchedCredentialCount).isEqualTo(1)
            assertThat(onAuthenticationResult).isNull()
            assertThat(failedAuthenticationAttempts).isEqualTo(0)
        }

    @Test
    fun protectedUserMatched_switchRefused_neitherSucceedsNorCounts() =
        kosmos.runTest {
            dispatchAnswers(isSuccessful = false, userId = PROTECTED_USER)

            assertThat(underTest.authenticate(FakeAuthenticationRepository.DEFAULT_PIN))
                .isEqualTo(AuthenticationResult.SKIPPED)

            assertThat(onAuthenticationResult).isNull()
            assertThat(failedAuthenticationAttempts).isEqualTo(0)
        }

    @Test
    fun user0Matched_unlocksUser0() =
        kosmos.runTest {
            dispatchAnswers(isSuccessful = true)

            assertThat(underTest.authenticate(FakeAuthenticationRepository.DEFAULT_PIN))
                .isEqualTo(AuthenticationResult.SUCCEEDED)

            assertThat(onAuthenticationResult?.isSuccessful).isTrue()
            assertThat(onAuthenticationResult?.userId).isEqualTo(UserHandle.USER_SYSTEM)
        }

    @Test
    fun noMatch_countsForUser0() =
        kosmos.runTest {
            dispatchAnswers(isSuccessful = false)

            assertThat(underTest.authenticate(FakeAuthenticationRepository.WRONG_PIN))
                .isEqualTo(AuthenticationResult.FAILED)

            assertThat(failedAuthenticationAttempts).isEqualTo(1)
            assertThat(onAuthenticationResult?.isSuccessful).isFalse()
            assertThat(underTest.lockoutEndTime).isNull()
        }

    @Test
    fun duringUser0Lockout_entryIsStillChecked_butNotCountedForUser0() =
        kosmos.runTest {
            repository.reportLockoutStarted(30.seconds, UserHandle.USER_SYSTEM)
            dispatchAnswers(isSuccessful = false, lockout = 20.seconds)

            assertThat(underTest.authenticate(FakeAuthenticationRepository.WRONG_PIN))
                .isEqualTo(AuthenticationResult.FAILED)

            assertThat(repository.dispatchedCredentialCount).isEqualTo(1)
            assertThat(failedAuthenticationAttempts).isEqualTo(0)
            // the lockout the entry was refused for is shown, and the pad stays usable
            assertThat(underTest.lockoutEndTime).isNotNull()
            assertThat(underTest.dispatchesOnMainLockScreen()).isTrue()
        }

    @Test
    fun notForPattern() =
        kosmos.runTest {
            repository.setAuthenticationMethod(Pattern)
            runCurrent()
            dispatchAnswers(isSuccessful = true, userId = PROTECTED_USER)

            assertThat(underTest.dispatchesOnMainLockScreen()).isFalse()
            underTest.authenticate(FakeAuthenticationRepository.DEFAULT_PATTERN)
            assertThat(repository.dispatchedCredentialCount).isEqualTo(0)
        }

    @Test
    fun dispatchedUserEntered_completesOnlyTheSelectedUser() =
        kosmos.runTest {
            repository.dispatchedUserEntered.emit(PROTECTED_USER)
            runCurrent()
            assertThat(onAuthenticationResult).isNull()

            // the selected user is user 0 here; the repository only emits the matched user
            repository.dispatchedUserEntered.emit(UserHandle.USER_SYSTEM)
            runCurrent()
            assertThat(onAuthenticationResult?.isSuccessful).isTrue()
            assertThat(onAuthenticationResult?.userId).isEqualTo(UserHandle.USER_SYSTEM)
        }

    @Test
    fun dispatchedUserEntered_notConfirmed_doesNotComplete() =
        kosmos.runTest {
            // e.g. the screen went off after the switch completed
            repository.confirmsDispatchedUserEntered = false
            repository.dispatchedUserEntered.emit(UserHandle.USER_SYSTEM)
            runCurrent()
            assertThat(onAuthenticationResult).isNull()
        }

    private companion object {
        const val PROTECTED_USER = 10
    }
}
