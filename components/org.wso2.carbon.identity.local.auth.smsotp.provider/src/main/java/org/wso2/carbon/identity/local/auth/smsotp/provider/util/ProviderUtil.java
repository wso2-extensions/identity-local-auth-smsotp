/*
 * Copyright (c) 2023, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.local.auth.smsotp.provider.util;

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.central.log.mgt.utils.LogConstants;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.local.auth.smsotp.provider.constant.Constants;
import org.wso2.carbon.utils.DiagnosticLog;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * This class represents the provider utility.
 *
 * @version 1.0.0
 * @since 1.0.0
 */
public class ProviderUtil {

    private static final Log LOG = LogFactory.getLog(ProviderUtil.class);

    /**
     * Log an SMS provider failure as a warning, unless server logs are skipped for tenant SMS provider failures.
     *
     * @param log     Log of the provider.
     * @param message Log message.
     */
    public static void logProviderFailure(Log log, String message) {

        if (!LoggerUtils.isServerLogSkipped(LogConstants.TENANT_CONNECTION_SMS)) {
            log.warn(message);
        }
    }

    /**
     * Hash the given telephone number using SHA-256 to print in logs. This is to avoid printing the telephone
     * number as a PII.
     * @param telephoneNumber Telephone number to be hashed.
     * @return Hashed telephone number.
     */
    public static String hashTelephoneNumber(String telephoneNumber) {

        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA3-256");
            final byte[] hash = digest.digest(telephoneNumber.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                hexString.append(String.format("%02X", b));
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException ex) {
            LOG.error("Error while hashing the telephone number.", ex);
            return "---";
        }
    }

    /**
     * Parse a positive integer value, or return the given default when blank/invalid/non-positive.
     *
     * @param value        String to parse.
     * @param defaultValue Default value to return on failure.
     * @return Parsed positive int, or defaultValue.
     */
    public static int parsePositiveOrDefault(String value, int defaultValue) {

        if (StringUtils.isBlank(value)) {
            return defaultValue;
        }
        try {
            int parsed = Integer.parseInt(value.trim());
            return parsed > 0 ? parsed : defaultValue;
        } catch (NumberFormatException exception) {
            return defaultValue;
        }
    }

    /**
     * Converts a status reported by an SMS provider into a value which can be recorded in a diagnostic log. A null
     * status is returned as null rather than as the string "null", so that the provider status is left out of the
     * log instead of being recorded with a misleading value.
     *
     * @param status Status reported by the SMS provider. Can be null.
     * @return String representation of the status, or null if the provider did not report one.
     */
    public static String toProviderStatus(Object status) {

        return status == null ? null : String.valueOf(status);
    }

    /**
     * Trigger Diagnostic Log Event.
     *
     * @param resultMessage Result message.
     * @param resultStatus  Result status.
     * @param provider      SMS provider name.
     * @param mobile        Mobile number.
     */
    public static void triggerDiagnosticLogEvent(String resultMessage, String mobile, String provider,
                                                 DiagnosticLog.ResultStatus resultStatus) {

        triggerDiagnosticLogEvent(resultMessage, mobile, provider, null, resultStatus);
    }

    /**
     * Trigger Diagnostic Log Event including the status returned by the SMS provider. The provider status is added
     * as a separate input parameter so that the response of the SMS provider can be traced for a given SMS.
     *
     * @param resultMessage  Result message.
     * @param mobile         Mobile number.
     * @param provider       SMS provider name.
     * @param providerStatus Status returned by the SMS provider. Can be null if the provider did not return one.
     * @param resultStatus   Result status.
     */
    public static void triggerDiagnosticLogEvent(String resultMessage, String mobile, String provider,
                                                 String providerStatus,
                                                 DiagnosticLog.ResultStatus resultStatus) {

        if (!LoggerUtils.isDiagnosticLogsEnabled()) {
            return;
        }
        DiagnosticLog.DiagnosticLogBuilder diagnosticLogBuilder = new DiagnosticLog.DiagnosticLogBuilder(
                Constants.SMS_OTP_SERVICE, Constants.ActionIDs.SEND_SMS);
        diagnosticLogBuilder
                .resultMessage(resultMessage)
                .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                .configParam("provider", provider)
                .resultStatus(resultStatus)
                .inputParam(LogConstants.InputKeys.SUBJECT,
                        LoggerUtils.isLogMaskingEnable ? LoggerUtils.getMaskedContent(mobile) : mobile);
        if (StringUtils.isNotBlank(providerStatus)) {
            diagnosticLogBuilder.inputParam(Constants.InputKeys.PROVIDER_STATUS, providerStatus);
        }
        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
    }
}
