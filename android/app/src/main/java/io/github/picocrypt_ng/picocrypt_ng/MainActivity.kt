package io.github.picocrypt_ng.picocrypt_ng


import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.ui.res.stringResource
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.lifecycle.DEFAULT_ARGS_KEY
import androidx.lifecycle.viewmodel.CreationExtras
import androidx.lifecycle.viewmodel.MutableCreationExtras
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.launch
import androidx.lifecycle.lifecycleScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.unit.dp
import io.github.picocrypt_ng.picocrypt_ng.ui.components.AdvancedCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.AppGuideSettingsBar
import io.github.picocrypt_ng.picocrypt_ng.ui.components.CommentsCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.DecryptOptionsCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.DecryptionInfoCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.ErrorDialog
import io.github.picocrypt_ng.picocrypt_ng.ui.components.FileCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.LogoBar
import io.github.picocrypt_ng.picocrypt_ng.ui.components.PasswordCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.PrivacyCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.ProgressCard
import io.github.picocrypt_ng.picocrypt_ng.ui.components.TextScreen
import io.github.picocrypt_ng.picocrypt_ng.ui.components.VaultScreen
import io.github.picocrypt_ng.picocrypt_ng.ui.components.WorkButton
import io.github.picocrypt_ng.picocrypt_ng.ui.theme.PicocryptNGTheme

class MainActivity : ComponentActivity() {
    // Exported launch extras are not process-restoration authority.
    override val defaultViewModelCreationExtras: CreationExtras
        get() = MutableCreationExtras(super.defaultViewModelCreationExtras).apply {
            this[DEFAULT_ARGS_KEY] = Bundle.EMPTY
        }

    // Permission launcher for notification permission (Android 13+)
    private val requestPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted: Boolean ->
        // Permission result handled - notification service will check permission before showing
    }
    
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguage.wrap(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Apply screenshot protection before the first frame so the cold-start frame is
        // already secure under the default-ON setting. Orthogonal to enableEdgeToEdge().
        val settingsRepository = SettingsRepository.getInstance(this)
        if (settingsRepository.screenshotProtectionEnabled.value) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }

        enableEdgeToEdge()

        lifecycleScope.launch {
            check(StartupCleanup.runBeforeUi(this@MainActivity)) {
                "Startup cleanup failed before UI initialization"
            }

            requestNotificationPermissionIfNeeded()
            showMainContent(settingsRepository)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        // Request notification permission if needed (Android 13+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    android.Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissionLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun showMainContent(settingsRepository: SettingsRepository) {
        setContent {
            PicocryptNGTheme {
                // Optional fingerprint interface lock (Android 9+). It
                // gates the whole UI identically whatever vault slot
                // exists, and never opens the vault itself.
                val biometricEnabled by
                    settingsRepository.biometricLockEnabled.collectAsState()
                val appLanguage by settingsRepository.appLanguage.collectAsState()
                val onLanguageChange: (String?) -> Unit = { tag ->
                    settingsRepository.setAppLanguage(tag)
                    // Recreating applies the locale and layout direction
                    // everywhere. ON_STOP locks Text/Vault first, so no
                    // open secret survives the language switch.
                    recreate()
                }
                var appLocked by remember {
                    mutableStateOf(
                        settingsRepository.biometricLockEnabled.value &&
                            AppLock.canUse(this@MainActivity),
                    )
                }
                val lockLifecycleOwner = LocalLifecycleOwner.current
                val vaultViewModel: VaultViewModel = viewModel()
                val textViewModel: TextViewModel = viewModel()
                // P0-2: single activity-level lock owner, any tab.
                DisposableEffect(lockLifecycleOwner) {
                    val observer = LifecycleEventObserver { _, event ->
                        if (event == Lifecycle.Event.ON_STOP && !AppLock.pickerInFlight()) {
                            vaultViewModel.lock(); textViewModel.lock()
                        }
                    }
                    lockLifecycleOwner.lifecycle.addObserver(observer)
                    onDispose { lockLifecycleOwner.lifecycle.removeObserver(observer) }
                }
                LaunchedEffect(Unit) {
                    while (true) {
                        kotlinx.coroutines.delay(10_000)
                        val now = System.currentTimeMillis()
                        if (now - vaultViewModel.lastActivityMs > 120_000) vaultViewModel.lock()
                        if (now - textViewModel.lastActivityMs > 120_000) textViewModel.lock()
                    }
                }
                DisposableEffect(lockLifecycleOwner, biometricEnabled) {
                    val observer = LifecycleEventObserver { _, event ->
                        if (event == Lifecycle.Event.ON_START) {
                            AppLock.consumePickerReturn()
                        }
                        if (event == Lifecycle.Event.ON_STOP && biometricEnabled &&
                            !AppLock.pickerInFlight() &&
                            AppLock.canUse(this@MainActivity)
                        ) {
                            appLocked = true
                        }
                    }
                    lockLifecycleOwner.lifecycle.addObserver(observer)
                    onDispose { lockLifecycleOwner.lifecycle.removeObserver(observer) }
                }
                if (appLocked) {
                    SideEffect {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                    val unlockTitle = stringResource(R.string.biometric_unlock_title)
                    val cancelLabel = stringResource(R.string.text_cancel)
                    LaunchedEffect(Unit) {
                        AppLock.prompt(this@MainActivity, unlockTitle, cancelLabel) {
                            appLocked = false
                        }
                    }
                    // Centered 3DN logo, generous empty space, and a
                    // small pill button below: a normal tap opens the
                    // system fingerprint prompt. No hold, no full width.
                    // Background follows the system light/dark theme
                    // (the window default stayed white in dark mode).
                    Surface(
                        modifier = Modifier.fillMaxSize(),
                        color = MaterialTheme.colorScheme.background,
                    ) {
                    Column(
                        modifier = Modifier.fillMaxSize().padding(16.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        AppGuideSettingsBar(appLanguage, onLanguageChange)
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                        LogoBar()
                        Spacer(Modifier.height(32.dp))
                        Button(
                            onClick = {
                                AppLock.prompt(this@MainActivity, unlockTitle, cancelLabel) {
                                    appLocked = false
                                }
                            },
                            shape = RoundedCornerShape(50),
                            contentPadding = ButtonDefaults.ContentPadding,
                        ) {
                            Text(stringResource(R.string.biometric_unlock))
                        }
                        }
                    }
                    }
                    return@PicocryptNGTheme
                }
                Scaffold { innerPadding ->
                    Column(modifier = Modifier.padding(innerPadding)) {
                        // Swipe and tap both switch tabs; the pager is the
                        // single source of truth for the selected tab.
                        val pagerState = rememberPagerState(pageCount = { 3 })
                        val scope = rememberCoroutineScope()
                        val filesScreenshotProtection by
                            settingsRepository.screenshotProtectionEnabled.collectAsState()
                        // FLAG_SECURE has exactly one owner: this pager-level
                        // decision. Text/Vault are secure whenever either is
                        // current, settling, or even partially visible during
                        // a swipe; the Files toggle applies only once Files is
                        // fully settled and nothing else can be on screen.
                        // Per-screen DisposableEffects and a separate settings
                        // collector both cleared the flag while a sensitive
                        // page was visible (adjacent-page dispose and the
                        // collector re-emitting false on STARTED), which let
                        // a screenshot through once.
                        val secureWindow = screenshotSecureWindow(
                            filesProtectionEnabled = filesScreenshotProtection,
                            currentPage = pagerState.currentPage,
                            settledPage = pagerState.settledPage,
                            isScrollInProgress = pagerState.isScrollInProgress,
                            currentPageOffsetFraction = pagerState.currentPageOffsetFraction,
                        )
                        SideEffect {
                            if (secureWindow) {
                                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                            } else {
                                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                            }
                        }
                        AppGuideSettingsBar(appLanguage, onLanguageChange)
                        TabRow(selectedTabIndex = pagerState.currentPage) {
                            Tab(
                                selected = pagerState.currentPage == 0,
                                onClick = { scope.launch { pagerState.animateScrollToPage(0) } },
                                text = { Text(stringResource(R.string.tab_files)) },
                            )
                            Tab(
                                selected = pagerState.currentPage == 1,
                                onClick = { scope.launch { pagerState.animateScrollToPage(1) } },
                                text = { Text(stringResource(R.string.tab_text)) },
                            )
                            Tab(
                                selected = pagerState.currentPage == 2,
                                onClick = { scope.launch { pagerState.animateScrollToPage(2) } },
                                text = { Text(stringResource(R.string.tab_vault)) },
                            )
                        }
                        HorizontalPager(
                            state = pagerState,
                            modifier = Modifier.fillMaxSize(),
                        ) { page ->
                            when (page) {
                                0 -> MainLayout()
                                1 -> TextScreen()
                                else -> VaultScreen()
                            }
                        }
                    }
                }
            }
        }
    }

}



/**
 * Whether the activity window must carry FLAG_SECURE. The Files toggle
 * governs only a fully settled Files page; any other page, any scroll in
 * progress, or any nonzero page offset means Text or Vault is or may be
 * partially visible, so the window stays secure regardless of the toggle.
 */
internal fun screenshotSecureWindow(
    filesProtectionEnabled: Boolean,
    currentPage: Int,
    settledPage: Int,
    isScrollInProgress: Boolean,
    currentPageOffsetFraction: Float,
): Boolean {
    val filesFullySettled = currentPage == 0 && settledPage == 0 &&
        !isScrollInProgress && currentPageOffsetFraction == 0f
    return filesProtectionEnabled || !filesFullySettled
}

@Composable
fun MainLayout() {
    // Create ViewModels. The default SavedStateViewModelFactory (the Activity's
    // defaultViewModelProviderFactory) injects both the Application and a registry-backed
    // SavedStateHandle into MainViewModel's (Application, SavedStateHandle) constructor, so
    // its saved fields survive process death.
    val mainViewModel: MainViewModel = viewModel()
    val operationViewModel: OperationViewModel = viewModel()
    // Static for the loaded AAR and intentionally separate from fresh native
    // admission performed for every operation.
    val pcv3AndroidPolicyState = GoBridge.pcv3AndroidPolicyState

    // Drive the operation polling cadence from the Compose lifecycle: poll at foreground
    // frequency while RESUMED, drop to background frequency on pause/dispose.
    LifecycleResumeEffect(operationViewModel) {
        operationViewModel.resumePolling()
        onPauseOrDispose { operationViewModel.pausePolling() }
    }

    // Observe form state from ViewModel
    val formData by mainViewModel.formState.collectAsState()

    // Observe error state from ViewModel
    val errorMessage by mainViewModel.errorMessage.collectAsState()

    // Screenshot-protection setting, observed from the process-singleton repository.
    val context = LocalContext.current
    val settingsRepository = remember { SettingsRepository.getInstance(context.applicationContext) }
    val screenshotProtection by settingsRepository.screenshotProtectionEnabled.collectAsState()
    val biometricLock by settingsRepository.biometricLockEnabled.collectAsState()
    
    val scrollState = rememberScrollState()
    val focusManager = LocalFocusManager.current
    
    // Observe operation state to clear sensitive data when operation completes
    val operationState by operationViewModel.operationState.collectAsState()
    val pcv3Presentation by operationViewModel.pcv3Presentation.collectAsState()
    val pcv3Intent by operationViewModel.pcv3Intent.collectAsState()
    val pcv3Busy by operationViewModel.pcv3Busy.collectAsState()
    val pcv3Error by operationViewModel.pcv3Error.collectAsState()
    val pcv3ArtifactDetails by operationViewModel.pcv3ArtifactDetails.collectAsState()
    var previousOperationState by remember { mutableStateOf<OperationState?>(null) }
    
    LaunchedEffect(operationState) {
        val previous = previousOperationState
        
        // If operation was cleared after completion, clear sensitive FormData
        // BUT: Don't clear files if it was a password/auth error (user might retry)
        if (previous != null && previous.done && operationState == null) {
            // Check if this was a password/auth error - if so, preserve files for retry
            val isPasswordError = previous.error?.isPasswordError() == true
            
            if (isPasswordError) {
                // Password error - only clear passwords, preserve files and settings for retry
                mainViewModel.clearLegacyForm(previous, clearFiles = false)
            } else {
                // Non-password error or success - full cleanup
                mainViewModel.clearLegacyForm(previous, clearFiles = true)
            }
        }
        
        previousOperationState = operationState
    }

    // Compute visibility for all cards upfront
    val isFileCardVisible = true // Always visible
    val isAnyOperationActive = operationState != null || pcv3Busy
    val isCommentsCardVisible = remember(formData) {
        if (!(formData.isEncrypt || formData.isDecrypt)) {
            false
        } else if (formData.isDecrypt) {
            // For decrypt: show if comments exist OR if decryptionInfo is not readable (to show "not readable" message)
            val decryptionInfo = formData.decryptionInfo
            formData.comments.isNotEmpty() || (decryptionInfo != null && !decryptionInfo.readable)
        } else {
            true // Always show for encrypt
        }
    }
    val isDecryptionInfoCardVisible = remember(formData) {
        formData.isDecrypt && formData.decryptionInfo != null
    }
    val isPasswordCardVisible = remember(formData) {
        formData.isEncrypt || formData.isDecrypt
    }
    val isAdvancedCardVisible = remember(formData) {
        formData.isEncrypt
    }
    val isConfiguredPcv3Selection =
        pcv3AndroidPolicyState == Pcv3AndroidPolicyState.CONFIGURED &&
            formData.isPcv3Selection && !formData.pcvUnavailable
    // A live consent projection is an independent lifecycle path; the static
    // policy flag itself grants neither a request nor operation authority.
    val isDecryptOptionsCardVisible = formData.isDecrypt || isConfiguredPcv3Selection ||
        (pcv3Presentation as? Pcv3Presentation.Live)?.consent != null
    val isKeyfileCardVisible = remember(formData) {
        if (!(formData.isEncrypt || formData.isDecrypt)) {
            false
        } else if (formData.isDecrypt) {
            // For decrypt: show if keyfiles required or if deniability mode (unknown)
            val decryptionInfo = formData.decryptionInfo
            decryptionInfo == null || !decryptionInfo.readable || decryptionInfo.keyfilesRequired
        } else {
            true // Always show for encrypt
        }
    }
    val isWorkButtonVisible = remember(formData) {
        formData.isEncrypt || formData.isDecrypt || isConfiguredPcv3Selection
    }
    
    // Collect only the currently visible cards, in render order. Arrangement.spacedBy(24.dp)
    // then yields no gap before the first card and 24.dp between consecutive cards — matching
    // the previous SpacerIf behavior without writing Compose state during composition.
    val visibleCards = buildList<@Composable () -> Unit> {
        if (isFileCardVisible) add {
            FileCard(
                viewModel = mainViewModel,
                enabled = !isAnyOperationActive && !formData.legacyStartPending,
                pcv3AndroidPolicyState = pcv3AndroidPolicyState,
            )
        }
        add {
            PrivacyCard(
                enabled = screenshotProtection,
                onChange = settingsRepository::setScreenshotProtectionEnabled,
                biometricEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    biometricLock
                } else {
                    null
                },
                onBiometricChange = settingsRepository::setBiometricLockEnabled,
            )
        }
        if (isCommentsCardVisible) add { CommentsCard(mainViewModel) }
        if (isDecryptionInfoCardVisible) add { DecryptionInfoCard(mainViewModel) }
        if (isPasswordCardVisible) add { PasswordCard(mainViewModel) }
        if (isAdvancedCardVisible) add {
            AdvancedCard(mainViewModel, pcv3AndroidPolicyState = pcv3AndroidPolicyState)
        }
        if (isDecryptOptionsCardVisible) add {
            DecryptOptionsCard(
                viewModel = mainViewModel,
                pcv3Presentation = pcv3Presentation,
                onSelectPcv3ConsentRole = operationViewModel::selectPcv3ConsentRole,
                onConfirmPcv3Consent = operationViewModel::confirmPcv3Consent,
                onRefusePcv3Consent = operationViewModel::refusePcv3Consent,
            )
        }
        if (isKeyfileCardVisible) add { KeyfileCard(mainViewModel) }
        if (isWorkButtonVisible) add {
            WorkButton(
                mainViewModel = mainViewModel,
                operationViewModel = operationViewModel,
                pcv3Presentation = pcv3Presentation,
            )
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(scrollState)
            .imePadding()
            .clickable( // Allow tapping outside of fields to unfocus them
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = { focusManager.clearFocus() }),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        LogoBar()

        // No gap between LogoBar and the first card; 24.dp between consecutive cards.
        Column(
            verticalArrangement = Arrangement.spacedBy(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            visibleCards.forEach { it() }
        }

        // ProgressCard is now a modal dialog, not part of scrollable content
        ProgressCard(
            mainViewModel = mainViewModel,
            operationViewModel = operationViewModel,
            pcv3Presentation = pcv3Presentation,
            pcv3Intent = pcv3Intent,
            onCancelPcv3 = operationViewModel::cancelPcv3,
            onClosePcv3Result = operationViewModel::dismissPcv3,
            onClosePcv3Archive = operationViewModel::closePcv3Archive,
            onBeginPcv3Archive = operationViewModel::beginPcv3Archive,
            onCompletePcv3Archive = operationViewModel::completePcv3Archive,
            pcv3ArtifactDetails = pcv3ArtifactDetails,
            onBeginPcv3Save = operationViewModel::beginPcv3Save,
            onCompletePcv3Save = operationViewModel::completePcv3Save,
            onDiscardPcv3Output = operationViewModel::discardPcv3Output,
            onInspectPcv3Artifact = operationViewModel::inspectPcv3Artifact,
            onLoadPcv3ArtifactPage = operationViewModel::loadPcv3ArtifactPage,
            onClosePcv3ArtifactInspection = operationViewModel::closePcv3ArtifactInspection,
        )
        
        // ErrorDialog for non-operation errors (file operations, etc.)
        ErrorDialog(
            error = errorMessage,
            onDismiss = { mainViewModel.clearError() }
        )
        ErrorDialog(
            // A cleanup failure never replaces or obscures the native terminal result.
            // Once that result is dismissed, the retained cleanup error is shown.
            // Save failures remain visible while the output awaits another destination.
            error = pcv3VisibleError(pcv3Error, pcv3Presentation),
            onDismiss = operationViewModel::clearPcv3Error,
        )
    }
}
