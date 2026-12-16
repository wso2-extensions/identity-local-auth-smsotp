/*
 * Copyright (c) 2023-2026, WSO2 LLC. (https://www.wso2.com).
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

package org.wso2.carbon.identity.local.auth.smsotp.provider.impl;

import com.twilio.Twilio;
import com.twilio.exception.ApiException;
import com.twilio.rest.api.v2010.account.Message;
import com.twilio.type.PhoneNumber;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.local.auth.smsotp.provider.Provider;
import org.wso2.carbon.identity.local.auth.smsotp.provider.constant.Constants;
import org.wso2.carbon.identity.local.auth.smsotp.provider.exception.ProviderException;
import org.wso2.carbon.identity.local.auth.smsotp.provider.model.SMSData;
import org.wso2.carbon.identity.local.auth.smsotp.provider.util.ProviderUtil;
import org.wso2.carbon.identity.notification.sender.tenant.config.dto.SMSSenderDTO;
import org.wso2.carbon.utils.DiagnosticLog;

/**
 * Implementation for the Twilio SMS provider for Twilio SMS gateway.
 *
 * @version 1.0.0
 * @since 1.0.0
 */
public class TwilioProvider implements Provider {

    private static final Log LOG = LogFactory.getLog(TwilioProvider.class);

    @Override
    public String getName() {
        return Constants.TWILIO;
    }

    @Override
    public void send(SMSData smsData, SMSSenderDTO smsSenderDTO, String tenantDomain) throws ProviderException {

        if (StringUtils.isBlank(smsData.getToNumber())) {
            throw new ProviderException("To number is null or blank. Cannot send SMS");
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Sending SMS to " + ProviderUtil.hashTelephoneNumber(smsData.getToNumber())
                    + " using Twilio provider");
        }

        try {
            String accountSid = smsSenderDTO.getKey();
            String authToken = smsSenderDTO.getSecret();
            String senderName = smsSenderDTO.getSender();

            Twilio.init(accountSid, authToken);
            PhoneNumber to = new PhoneNumber(smsData.getToNumber());
            PhoneNumber from = new PhoneNumber(senderName);
            Message message = Message.creator(to, from, smsData.getBody()).create();

            if (message.getStatus() == Message.Status.FAILED) {
                Message.Status status = message.getStatus();
                Integer errorCode = message.getErrorCode();
                String errorText = message.getErrorMessage();

                ProviderUtil.triggerDiagnosticLogEvent(
                        String.format("Error occurred while sending SMS. Status : %s. Error: %s", status, errorText),
                        smsData.getToNumber(), Constants.TWILIO, ProviderUtil.toProviderStatus(status),
                        DiagnosticLog.ResultStatus.FAILED);
                ProviderUtil.logProviderFailure(LOG, "Error occurred while sending SMS to "
                        + ProviderUtil.hashTelephoneNumber(smsData.getToNumber()) + " using Twilio."
                        + " Status: " + status + ". Error: " + errorText);
                Constants.ErrorMessage error = resolveTwilioMessageError(errorCode);
                throw new ProviderException(error.getCode(), error.getMessage());
            } else if (message.getStatus() == null) {
                /* The provider returned without an error but reported no status at all. That is not the provider
                 rejecting the SMS, and the request did reach it, so this is not recorded as a failure. The result
                 message says no status was reported rather than claiming the provider accepted the SMS, which it
                 never said. A result status of its own is not available here, since DiagnosticLog only carries
                 SUCCESS and FAILED and renders an unset one as the string "null". */
                ProviderUtil.triggerDiagnosticLogEvent(
                        "SMS was submitted to the SMS provider, which reported no status for it.",
                        smsData.getToNumber(), Constants.TWILIO, null, DiagnosticLog.ResultStatus.SUCCESS);
                if (LOG.isDebugEnabled()) {
                    LOG.debug("SMS submitted to " + ProviderUtil.hashTelephoneNumber(smsData.getToNumber())
                            + " using Twilio, which reported no status for it.");
                }
            } else if (isNotAcceptedByProvider(message.getStatus())) {
                /* The provider reported a status which says the message was not accepted for delivery. Recording
                 it as a success would claim the SMS was sent when the provider says otherwise. The existing
                 behaviour of not failing the flow for these statuses is left unchanged. */
                ProviderUtil.triggerDiagnosticLogEvent(
                        String.format("SMS was not accepted by the SMS provider. Status: %s.", message.getStatus()),
                        smsData.getToNumber(), Constants.TWILIO, ProviderUtil.toProviderStatus(message.getStatus()),
                        DiagnosticLog.ResultStatus.FAILED);
                ProviderUtil.logProviderFailure(LOG, "SMS to "
                        + ProviderUtil.hashTelephoneNumber(smsData.getToNumber())
                        + " was not accepted by Twilio. Status: " + message.getStatus());
            } else {
                ProviderUtil.triggerDiagnosticLogEvent("SMS was accepted by the SMS provider.",
                        smsData.getToNumber(), Constants.TWILIO, ProviderUtil.toProviderStatus(message.getStatus()),
                        DiagnosticLog.ResultStatus.SUCCESS);
                if (LOG.isDebugEnabled()) {
                    LOG.debug("SMS sent to " + ProviderUtil.hashTelephoneNumber(smsData.getToNumber())
                            + " using Twilio." + " Status: " + message.getStatus());
                }
            }
        } catch (ApiException e) {
            Integer status = e.getStatusCode();
            String errorText = StringUtils.isNotBlank(e.getMessage()) ? e.getMessage() : e.getCause().getMessage();

            ProviderUtil.triggerDiagnosticLogEvent(
                    String.format("Error occurred while sending SMS. Status : %s. Error: %s", status, errorText),
                    smsData.getToNumber(), Constants.TWILIO, ProviderUtil.toProviderStatus(status),
                    DiagnosticLog.ResultStatus.FAILED);
            ProviderUtil.logProviderFailure(LOG, "Error occurred while sending SMS to "
                    + ProviderUtil.hashTelephoneNumber(smsData.getToNumber()) + " using Twilio."
                    + " Status: " + e.getStatusCode() + ". Error: " + errorText);
            Constants.ErrorMessage error = resolveTwilioApiError(status);
            throw new ProviderException(error.getCode(), error.getMessage(), e);
        } catch (Exception e) {
            throw new ProviderException("Error occurred while sending SMS to "
                    + ProviderUtil.hashTelephoneNumber(smsData.getToNumber())
                    + " using Twilio", e);
        }
    }

    private Constants.ErrorMessage resolveTwilioMessageError(Integer twilioErrorCode) {

        if (twilioErrorCode == null) {
            return Constants.ErrorMessage.MESSAGE_DELIVERY_FAILED;
        }
        switch (twilioErrorCode) {
            case 30001:
                return Constants.ErrorMessage.TOO_MANY_REQUESTS;
            case 30002:
                return Constants.ErrorMessage.ACCOUNT_SUSPENDED;
            case 30003:
            case 30005:
            case 30006:
                return Constants.ErrorMessage.UNDELIVERABLE_NUMBER;
            case 30004:
            case 30007:
                return Constants.ErrorMessage.CARRIER_FILTERED;
            default:
                return Constants.ErrorMessage.MESSAGE_DELIVERY_FAILED;
        }
    }

    /**
     * Checks whether the status reported by Twilio means the message was not accepted for delivery. Twilio reports
     * these statuses without an error code, so they are not covered by the failed status check, yet they must not
     * be recorded as a successfully sent SMS.
     *
     * @param status Status reported by Twilio for the message. Can be null.
     * @return true if Twilio reported a status which does not confirm the message was accepted.
     */
    /**
     * Reports whether the status returned by the provider says the SMS was not accepted for delivery. A missing
     * status is handled by the caller before this is reached, since the provider not reporting a status is not
     * the provider rejecting the SMS.
     *
     * @param status Status reported by the provider for the message.
     * @return true when the provider reported a status which says the SMS was not accepted.
     */
    private boolean isNotAcceptedByProvider(Message.Status status) {

        return Message.Status.UNDELIVERED == status || Message.Status.CANCELED == status;
    }

    private Constants.ErrorMessage resolveTwilioApiError(Integer httpStatus) {

        if (httpStatus == null) {
            return Constants.ErrorMessage.SMS_SEND_FAILED;
        }
        if (httpStatus >= 500) {
            return Constants.ErrorMessage.SERVER_ERROR;
        }
        switch (httpStatus) {
            case 400:
                return Constants.ErrorMessage.BAD_REQUEST;
            case 401:
                return Constants.ErrorMessage.UNAUTHORIZED;
            case 403:
                return Constants.ErrorMessage.FORBIDDEN;
            case 429:
                return Constants.ErrorMessage.TOO_MANY_REQUESTS;
            default:
                return Constants.ErrorMessage.SMS_SEND_FAILED;
        }
    }
}
