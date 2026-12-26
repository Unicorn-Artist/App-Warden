package com.appshield.scanner

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.compose.runtime.mutableStateOf
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.appshield.scanner.model.ActionSeverity
import com.appshield.scanner.ui.components.FloatingBottomNavBar
import com.appshield.scanner.ui.components.NavTab
import com.appshield.scanner.ui.screens.ActionsScreen
import com.appshield.scanner.ui.screens.AppDetailsScreen
import com.appshield.scanner.ui.screens.AppShieldHomeScreen
import com.appshield.scanner.ui.screens.SettingsScreen
import com.appshield.scanner.ui.theme.AppShieldTheme
import com.appshield.scanner.ui.theme.Surface
import com.appshield.scanner.viewmodel.AppShieldViewModel

class MainActivity : ComponentActivity() {
    private val incomingPackage = mutableStateOf<String?>(null)
    private val incomingApkUri = mutableStateOf<Uri?>(null)

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        extractIncomingIntent(intent)
    }

    private fun extractIncomingIntent(intent: Intent?) {
        val pkg = intent?.getStringExtra("extra_package_name")
        if (!pkg.isNullOrBlank()) {
            incomingPackage.value = pkg
        }
        if (intent?.action == Intent.ACTION_VIEW && intent.data != null) {
            val scheme = intent.data?.scheme?.lowercase()
            if (scheme == "content" || scheme == "file") {
                incomingApkUri.value = intent.data
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.Black.toArgb()),
            navigationBarStyle = SystemBarStyle.dark(Color.Black.toArgb())
        )

        extractIncomingIntent(intent)

        setContent {
            AppShieldTheme {
                val vm: AppShieldViewModel = viewModel()
                val uiState by vm.uiState.collectAsStateWithLifecycle()
                val navController = rememberNavController()
                val backStack by navController.currentBackStackEntryAsState()
                val currentRoute = backStack?.destination?.route ?: NavTab.HOME.route
                val lifecycleOwner = LocalLifecycleOwner.current

                DisposableEffect(lifecycleOwner) {
                    val observer = LifecycleEventObserver { _, event ->
                        if (event == Lifecycle.Event.ON_RESUME) {
                            vm.refreshPackagesIfChanged()
                        }
                    }
                    lifecycleOwner.lifecycle.addObserver(observer)
                    onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
                }

                val pendingPkg = incomingPackage.value
                LaunchedEffect(pendingPkg) {
                    if (!pendingPkg.isNullOrBlank()) {
                        vm.openAppDetails(pendingPkg)
                        incomingPackage.value = null
                        navController.navigate(NavTab.ANALYZER.route) {
                            launchSingleTop = true
                        }
                    }
                }

                val pendingApk = incomingApkUri.value
                LaunchedEffect(pendingApk) {
                    if (pendingApk != null) {
                        vm.openExternalApk(pendingApk)
                        incomingApkUri.value = null
                        navController.navigate(NavTab.ANALYZER.route) {
                            launchSingleTop = true
                        }
                    }
                }

                LaunchedEffect(uiState.toastMessage) {
                    val msg = uiState.toastMessage ?: return@LaunchedEffect
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_SHORT).show()
                    vm.clearToast()
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Surface)
                        .statusBarsPadding()
                ) {
                    NavHost(
                        navController = navController,
                        startDestination = NavTab.HOME.route,
                        modifier = Modifier.fillMaxSize()
                    ) {
                        composable(NavTab.HOME.route) {
                            AppShieldHomeScreen(
                                uiState = uiState,
                                onToggleSearch = vm::toggleSearchVisible,
                                onSearchQueryChange = vm::setSearchQuery,
                                onOpenSettings = {
                                    navController.navigate(NavTab.SETTINGS.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                },
                                onOpenActions = {
                                    vm.refreshRecommendedActions()
                                    navController.navigate(NavTab.ACTIONS.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                },
                                onScanNow = { vm.startScan(onlyCurrentSegment = false) },
                                onScanModeChange = vm::setScanMode,
                                onPickExternalApk = { uri ->
                                    vm.openExternalApk(uri)
                                    navController.navigate(NavTab.ANALYZER.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                },
                                onSegmentChange = vm::setSegment,
                                onSortChange = vm::setSortOption,
                                onToggleSortDirection = vm::toggleSortDirection,
                                onRiskFilterChange = vm::setRiskFilter,
                                onResetFilters = vm::clearAllFilters,
                                onMissingVtDecision = vm::respondToMissingVt,
                                onAppClick = { app ->
                                    vm.openAppDetails(app.packageName)
                                    navController.navigate(NavTab.ANALYZER.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                }
                            )
                        }

                        composable(NavTab.ANALYZER.route) {
                            AppDetailsScreen(
                                uiState = uiState,
                                onBack = {
                                    if (!navController.popBackStack(NavTab.HOME.route, inclusive = false)) {
                                        navController.navigate(NavTab.HOME.route) {
                                            popUpTo(navController.graph.startDestinationId) { inclusive = true }
                                            launchSingleTop = true
                                        }
                                    }
                                },
                                onEnsureLoaded = vm::ensureDefaultDetailLoaded,
                                onPickExternalApk = vm::openExternalApk,
                                onQueryVt = { vm.queryVirusTotalForCurrentDetail() },
                                onUploadVt = vm::uploadCurrentApkToVt,
                                onLaunchApp = vm::launchApp,
                                onLaunchComponent = vm::launchComponent,
                                onUninstall = vm::requestUninstall,
                                onOpenAppInfo = vm::openSystemAppInfo,
                                onShareApk = vm::shareApk,
                                onReverifyActions = vm::refreshRecommendedActions,
                                onCheckCves = { vm.checkCvesForCurrentDetail(forceRefresh = true) }
                            )
                        }

                        composable(NavTab.ACTIONS.route) {
                            ActionsScreen(
                                uiState = uiState,
                                onRefreshActions = vm::refreshRecommendedActions,
                                onAppClick = { pkg ->
                                    vm.openAppDetails(pkg)
                                    navController.navigate(NavTab.ANALYZER.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                },
                                onOpenSettings = {
                                    navController.navigate(NavTab.SETTINGS.route) {
                                        popUpTo(NavTab.HOME.route) { inclusive = false }
                                        launchSingleTop = true
                                    }
                                }
                            )
                        }

                        composable(NavTab.SETTINGS.route) {
                            SettingsScreen(
                                uiState = uiState,
                                initialVtKey = vm.getSavedVtKeyRaw(),
                                onBack = {
                                    if (!navController.popBackStack(NavTab.HOME.route, inclusive = false)) {
                                        navController.navigate(NavTab.HOME.route) {
                                            popUpTo(navController.graph.startDestinationId) { inclusive = true }
                                            launchSingleTop = true
                                        }
                                    }
                                },
                                onSaveVtKey = vm::saveVtApiKey,
                                onTestVtKey = vm::testVtApiKey,
                                onAutoScanToggle = vm::setAutoScanNewInstalls,
                                onIncludeSystemToggle = vm::setIncludeSystemPackages,
                                onDefaultScanModeChange = vm::setScanMode,
                                onAutoSyncExodusToggle = vm::setAutoSyncExodus,
                                onAutoSyncCvesToggle = vm::setAutoSyncCves,
                                onAutoAuditIpcToggle = vm::setAutoAuditIpc,
                                onNotificationsToggle = vm::setNotificationsEnabled,
                                onUpdateExodus = vm::updateExodusTrackers,
                                onSyncCves = vm::syncCveDatabase,
                                onClearScanCache = vm::clearScanCache,
                                onRunSecurityAudit = vm::runQuickSecurityAudit,
                                onCloseSecurityAudit = vm::closeSecurityAudit,
                                onOpenAppInfo = vm::openSystemAppInfo
                            )
                        }
                    }

                    val actionBadgeCount = uiState.recommendedActions.count {
                        it.severity == ActionSeverity.CRITICAL || it.severity == ActionSeverity.WARNING
                    }
                    FloatingBottomNavBar(
                        currentRoute = currentRoute,
                        actionBadgeCount = actionBadgeCount,
                        onNavigate = { tab ->
                            if (tab == NavTab.ACTIONS) vm.refreshRecommendedActions()
                            if (tab == NavTab.HOME) {
                                if (!navController.popBackStack(NavTab.HOME.route, inclusive = false)) {
                                    navController.navigate(NavTab.HOME.route) {
                                        popUpTo(navController.graph.startDestinationId) { inclusive = true }
                                        launchSingleTop = true
                                    }
                                }
                            } else {
                                navController.navigate(tab.route) {
                                    popUpTo(NavTab.HOME.route) { inclusive = false }
                                    launchSingleTop = true
                                }
                            }
                        },
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .navigationBarsPadding()
                    )
                }
            }
        }
    }
}
