/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "SecurityKeyDevice.h"

#include "CtapHid.h"
#include "UsbIpSecurityKey.h"

SecurityKeyDevice::SecurityKeyDevice(QObject* parent)
    : QObject(parent)
{
    m_context.moveToThread(&m_thread);
    m_thread.start();
    QMetaObject::invokeMethod(
        &m_context,
        [this] {
            m_hid = new CtapHid();
            m_usb = new UsbIpSecurityKey();
            connect(m_usb, &UsbIpSecurityKey::reportReceived, m_hid, &CtapHid::receiveReport);
            connect(m_usb, &UsbIpSecurityKey::unplugged, m_hid, &CtapHid::reset);
            connect(m_hid, &CtapHid::reportReady, m_usb, &UsbIpSecurityKey::sendReport);
            connect(m_hid, &CtapHid::requestReceived, this, &SecurityKeyDevice::requestReceived);
            connect(m_hid, &CtapHid::requestCanceled, this, &SecurityKeyDevice::requestCanceled);
            if (m_usb->listen()) {
                m_port = m_usb->port();
                m_busId = m_usb->busId();
            }
        },
        Qt::BlockingQueuedConnection);
}

SecurityKeyDevice::~SecurityKeyDevice()
{
    QMetaObject::invokeMethod(
        &m_context,
        [this] {
            delete m_usb;
            delete m_hid;
        },
        Qt::BlockingQueuedConnection);
    m_thread.quit();
    m_thread.wait();
}

bool SecurityKeyDevice::isListening() const
{
    return m_port != 0;
}

bool SecurityKeyDevice::isPluggedIn() const
{
    bool pluggedIn = false;
    QMetaObject::invokeMethod(
        m_usb, [&] { pluggedIn = m_usb->isPluggedIn(); }, Qt::BlockingQueuedConnection);
    return pluggedIn;
}

quint16 SecurityKeyDevice::port() const
{
    return m_port;
}

QString SecurityKeyDevice::busId() const
{
    return m_busId;
}

void SecurityKeyDevice::respond(quint64 id, const QByteArray& response)
{
    QMetaObject::invokeMethod(m_hid, [hid = m_hid, id, response] { hid->respond(id, response); }, Qt::QueuedConnection);
}
