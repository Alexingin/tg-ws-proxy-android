package com.amurcanov.tgwsproxy

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager

/**
 * Ключ текущей сети для памяти движка (src/netstate.rs).
 *
 * Мобильная сеть — код оператора той SIM, через которую идёт интернет.
 * Wi-Fi — отпечаток адреса роутера и DNS: имя сети Android отдаёт только
 * с разрешением на геолокацию, а просить его ради этого незачем.
 * Ключ никуда не отправляется, хранится только в кеше приложения.
 */
object NetworkKey {
    fun current(context: Context): String = try {
        compute(context.applicationContext)
    } catch (_: Exception) {
        ""
    }

    private fun compute(context: Context): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return ""
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = cm.activeNetwork ?: return ""
        val caps = cm.getNetworkCapabilities(network) ?: return ""
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                "cell:" + dataTelephony(context).networkOperator.orEmpty()
            else -> fingerprint(cm.getLinkProperties(network))?.let { "lan:$it" } ?: ""
        }
    }

    private fun fingerprint(lp: LinkProperties?): String? {
        if (lp == null) return null
        val gateway = lp.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress }
        val dns = lp.dnsServers.mapNotNull { it.hostAddress }
        if (gateway.isEmpty() && dns.isEmpty()) return null
        val raw = (gateway.sorted() + dns.sorted() + lp.domains.orEmpty()).joinToString("|")
        return Integer.toHexString(raw.hashCode())
    }

    /** TelephonyManager той SIM, через которую идёт интернет (важно при двух SIM). */
    fun dataTelephony(context: Context): TelephonyManager {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return tm
        var id = SubscriptionManager.INVALID_SUBSCRIPTION_ID
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            id = SubscriptionManager.getActiveDataSubscriptionId()
        }
        if (id == SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
            id = SubscriptionManager.getDefaultDataSubscriptionId()
        }
        return if (id == SubscriptionManager.INVALID_SUBSCRIPTION_ID) tm
        else tm.createForSubscriptionId(id)
    }
}
