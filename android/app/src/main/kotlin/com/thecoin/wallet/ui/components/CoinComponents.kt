package com.thecoin.wallet.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.thecoin.wallet.data.RecoveryScan
import com.thecoin.wallet.ui.SecretModalState
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont

@Composable
fun CoinCard(
    modifier: Modifier = Modifier,
    accentBorder: Color? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalCoinPalette.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = p.card,
        border = BorderStroke(1.dp, accentBorder ?: p.border),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = content,
        )
    }
}

@Composable
fun StatusPill(
    text: String,
    fg: Color,
    bg: Color,
    modifier: Modifier = Modifier,
    dotColor: Color? = null,
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(bg)
            .border(1.dp, fg.copy(alpha = 0.35f), RoundedCornerShape(999.dp))
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (dotColor != null) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(dotColor),
            )
        }
        Text(
            text = text,
            color = fg,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.ExtraBold,
        )
    }
}

@Composable
fun StackedAllocationBar(
    available: Long,
    immature: Long,
    pendingIn: Long,
    pendingOut: Long,
    modifier: Modifier = Modifier,
) {
    val p = LocalCoinPalette.current
    val total = (available + immature + pendingIn + pendingOut).coerceAtLeast(1L).toFloat()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(10.dp)
            .clip(RoundedCornerShape(999.dp))
            .background(p.elev)
            .border(1.dp, p.border, RoundedCornerShape(999.dp)),
        horizontalArrangement = Arrangement.spacedBy(1.dp),
    ) {
        if (available > 0) Box(Modifier.weight((available / total).coerceAtLeast(0.01f)).fillMaxSize().background(p.green))
        if (immature > 0) Box(Modifier.weight((immature / total).coerceAtLeast(0.01f)).fillMaxSize().background(p.amber))
        if (pendingIn > 0) Box(Modifier.weight((pendingIn / total).coerceAtLeast(0.01f)).fillMaxSize().background(p.sky))
        if (pendingOut > 0) Box(Modifier.weight((pendingOut / total).coerceAtLeast(0.01f)).fillMaxSize().background(p.red))
    }
}

@Composable
fun HashrateSparkline(
    history: List<Long>,
    modifier: Modifier = Modifier,
) {
    val p = LocalCoinPalette.current
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(92.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(p.inputBg)
            .border(1.dp, p.border, RoundedCornerShape(12.dp))
            .padding(8.dp),
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (history.size < 2) {
                drawLine(
                    color = p.borderStrong,
                    start = Offset(0f, size.height - 6f),
                    end = Offset(size.width, size.height - 6f),
                    strokeWidth = 2f,
                )
                return@Canvas
            }
            val maxVal = (history.maxOrNull() ?: 1L).coerceAtLeast(1L).toFloat()
            val stepX = size.width / (history.size - 1).coerceAtLeast(1)
            val linePath = Path()
            val fillPath = Path()

            history.forEachIndexed { i, v ->
                val x = i * stepX
                val y = size.height - 4f - (v / maxVal) * (size.height - 10f)
                if (i == 0) {
                    linePath.moveTo(x, y)
                    fillPath.moveTo(x, size.height)
                    fillPath.lineTo(x, y)
                } else {
                    linePath.lineTo(x, y)
                    fillPath.lineTo(x, y)
                }
            }
            fillPath.lineTo(size.width, size.height)
            fillPath.close()

            drawPath(
                path = fillPath,
                brush = Brush.verticalGradient(
                    colors = listOf(p.green.copy(alpha = 0.35f), Color.Transparent),
                ),
            )
            drawPath(
                path = linePath,
                color = p.green,
                style = Stroke(width = 3.5f, cap = StrokeCap.Round),
            )
        }
    }
}

@Composable
fun QrCodeMatrix(
    content: String,
    modifier: Modifier = Modifier,
) {
    val matrix = remember(content) {
        runCatching { QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 41, 41) }.getOrNull()
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(Color.White)
            .padding(14.dp)
            .aspectRatio(1f),
        contentAlignment = Alignment.Center,
    ) {
        if (matrix != null) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val cellW = size.width / matrix.width
                val cellH = size.height / matrix.height
                for (x in 0 until matrix.width) {
                    for (y in 0 until matrix.height) {
                        if (matrix[x, y]) {
                            drawRect(
                                color = Color(0xFF0A0A0A),
                                topLeft = Offset(x * cellW, y * cellH),
                                size = Size(cellW + 0.4f, cellH + 0.4f),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun SecretDialog(
    state: SecretModalState,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = LocalCoinPalette.current
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.card,
        title = { Text(state.title, color = p.text, fontWeight = FontWeight.ExtraBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Keep this completely private and back it up offline. Anyone with the necessary recovery credentials controls your COIN. Clipboard clearing is best effort; copying may leave a secret accessible to other apps.",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.soft,
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(p.amberDim)
                        .border(1.dp, p.amber.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                        .padding(12.dp),
                ) {
                    Text(
                        text = state.secretValue,
                        fontFamily = MonoFont,
                        fontSize = 13.sp,
                        lineHeight = 20.sp,
                        color = p.text,
                    )
                }
                if (state.meta.isNotBlank()) {
                    Text(state.meta, fontFamily = MonoFont, fontSize = 11.sp, color = p.soft)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onCopy(state.secretValue) },
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
            ) {
                Text("Copy Secret", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Done", color = p.soft) }
        },
    )
}

@Composable
fun VerifyPassphraseDialog(
    title: String,
    subtitle: String,
    onSubmit: (passphrase: String, onError: (String) -> Unit) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = LocalCoinPalette.current
    var pass by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.card,
        title = { Text(title, color = p.text, fontWeight = FontWeight.ExtraBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = p.soft)
                if (errorMsg != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.redDim)
                            .padding(10.dp),
                    ) {
                        Text(errorMsg!!, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                    }
                }
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it; errorMsg = null },
                    label = { Text("Vault Passphrase") },
                    singleLine = true,
                    visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = { showPass = !showPass }) {
                    Text(if (showPass) "Hide Passphrase" else "Show Passphrase", color = p.sky)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSubmit(pass) { err -> errorMsg = err } },
                enabled = pass.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
            ) {
                Text("Verify & Reveal", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = p.soft) }
        },
    )
}

@Composable
fun VaultPassphraseDialog(
    isEncryptMode: Boolean,
    onSubmit: (passphrase: String, confirm: String, onError: (String) -> Unit) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = LocalCoinPalette.current
    var pass by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.card,
        title = {
            Text(
                if (isEncryptMode) "Encrypt Wallet Vault" else "Unlock Encrypted Vault",
                color = p.text,
                fontWeight = FontWeight.ExtraBold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    if (isEncryptMode) "Protect your local keys with AES-256-GCM + PBKDF2 (600,000 rounds)."
                    else "Enter your vault passphrase to unlock your addresses, balances, and signing keys.",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.soft,
                )
                if (errorMsg != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.redDim)
                            .padding(10.dp),
                    ) {
                        Text(errorMsg!!, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                    }
                }
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it; errorMsg = null },
                    label = { Text("Passphrase") },
                    singleLine = true,
                    visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (isEncryptMode) {
                    OutlinedTextField(
                        value = confirm,
                        onValueChange = { confirm = it; errorMsg = null },
                        label = { Text("Confirm Passphrase") },
                        singleLine = true,
                        visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                TextButton(onClick = { showPass = !showPass }) {
                    Text(if (showPass) "Hide Passphrase" else "Show Passphrase", color = p.sky)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSubmit(pass, confirm) { err -> errorMsg = err } },
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
            ) {
                Text(if (isEncryptMode) "Encrypt Vault" else "Unlock Vault", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = p.soft) }
        },
    )
}

@Composable
fun ImportRestoreDialog(
    explorerUrl: String,
    onRestoreSeed: (mnemonic: String, bip39Passphrase: String, replaceExisting: Boolean, minScanIndices: Int, onError: (String) -> Unit) -> Unit,
    onImportKey: (hexKey: String, label: String, typePref: String, onError: (String) -> Unit) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = LocalCoinPalette.current
    var modeSeed by remember { mutableStateOf(true) }
    var mnemonic by remember { mutableStateOf("") }
    var bip39Passphrase by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var privHex by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    var typePref by remember { mutableStateOf("AUTO") }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var confirmReplace by remember { mutableStateOf(false) }
    var scanIndices by remember { mutableStateOf(RecoveryScan.DEFAULT_MIN_INDICES.toString()) }
    var isBusy by remember { mutableStateOf(false) }
    val minScanIndices = scanIndices.toIntOrNull()?.takeIf { it in 1..RecoveryScan.MAX_INDICES }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        containerColor = p.card,
        title = { Text("Log In / Restore Wallet", color = p.text, fontWeight = FontWeight.ExtraBold) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (modeSeed) {
                        Button(
                            onClick = { modeSeed = true; errorMsg = null; confirmReplace = false },
                            modifier = Modifier.weight(1f),
                            enabled = !isBusy,
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("12/24-Word Seed", fontSize = 12.sp) }
                        OutlinedButton(
                            onClick = { modeSeed = false; errorMsg = null; confirmReplace = false },
                            modifier = Modifier.weight(1f),
                            enabled = !isBusy,
                        ) { Text("Private Key", fontSize = 12.sp) }
                    } else {
                        OutlinedButton(
                            onClick = { modeSeed = true; errorMsg = null; confirmReplace = false },
                            modifier = Modifier.weight(1f),
                            enabled = !isBusy,
                        ) { Text("12/24-Word Seed", fontSize = 12.sp) }
                        Button(
                            onClick = { modeSeed = false; errorMsg = null; confirmReplace = false },
                            modifier = Modifier.weight(1f),
                            enabled = !isBusy,
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("Private Key", fontSize = 12.sp) }
                    }
                }
                if (errorMsg != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.redDim)
                            .padding(10.dp),
                    ) {
                        Text(errorMsg!!, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                    }
                }
                if (modeSeed) {
                    OutlinedTextField(
                        value = mnemonic,
                        enabled = !isBusy,
                        onValueChange = { mnemonic = it; errorMsg = null; confirmReplace = false },
                        label = { Text("BIP39 Recovery Phrase") },
                        placeholder = { Text("word1 word2 word3 ...") },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = bip39Passphrase,
                        enabled = !isBusy,
                        onValueChange = { bip39Passphrase = it; errorMsg = null; confirmReplace = false },
                        label = { Text("BIP-39 Passphrase (optional)") },
                        placeholder = { Text("Leave blank if none was used") },
                        singleLine = true,
                        visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    TextButton(onClick = { showPass = !showPass }) {
                        Text(if (showPass) "Hide Passphrase" else "Show Passphrase", color = p.sky, fontSize = 12.sp)
                    }
                    OutlinedTextField(
                        value = scanIndices,
                        enabled = !isBusy,
                        onValueChange = { scanIndices = it; errorMsg = null; confirmReplace = false },
                        label = { Text("Minimum indices to scan per type") },
                        isError = minScanIndices == null,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "Scans both external address types via $explorerUrl, sharing addresses only. Increase the scan range (1–${RecoveryScan.MAX_INDICES}) for widely spaced addresses. Funds beyond the scan may remain undiscovered.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.muted,
                    )
                } else {
                    OutlinedTextField(
                        value = privHex,
                        enabled = !isBusy,
                        onValueChange = { privHex = it; errorMsg = null },
                        label = { Text("64-char Hex Private Key") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = label,
                        enabled = !isBusy,
                        onValueChange = { label = it },
                        label = { Text("Label (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("AUTO" to "Auto", "SEGWIT" to "SegWit", "LEGACY" to "Legacy").forEach { (k, lbl) ->
                            val active = typePref == k
                            OutlinedButton(
                                onClick = { typePref = k },
                                enabled = !isBusy,
                                border = BorderStroke(1.dp, if (active) p.accent else p.borderStrong),
                            ) {
                                Text(lbl, color = if (active) p.accent else p.soft, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    isBusy = true
                    if (modeSeed) {
                        val shouldReplace = confirmReplace
                        val scanCount = minScanIndices ?: run { isBusy = false; return@Button }
                        onRestoreSeed(mnemonic, bip39Passphrase, shouldReplace, scanCount) { err ->
                            isBusy = false
                            errorMsg = err
                            confirmReplace = err.contains("Confirm replace", ignoreCase = true)
                        }
                    } else {
                        onImportKey(privHex, label, typePref) { isBusy = false; errorMsg = it }
                    }
                },
                enabled = !isBusy && (if (modeSeed) minScanIndices != null && mnemonic.isNotBlank() else privHex.isNotBlank()),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (modeSeed && confirmReplace) p.red else p.accent,
                    contentColor = if (modeSeed && confirmReplace) Color.White else p.accentInk,
                ),
            ) {
                Text(
                    when {
                        isBusy -> if (modeSeed) "Scanning…" else "Importing…"
                        modeSeed && confirmReplace -> "Replace Existing Seed"
                        modeSeed -> "Log In & Recover"
                        else -> "Import Key"
                    },
                    fontWeight = FontWeight.Bold,
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isBusy) { Text("Cancel", color = p.soft) }
        },
    )
}
