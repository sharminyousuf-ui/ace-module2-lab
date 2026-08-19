/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [p0, p1, p2, p3] = parts
    // Loopback: 127.0.0.0/8
    if (p0 === 127) return true
    // Private RFC 1918:
    // 10.0.0.0/8
    if (p0 === 10) return true
    // 172.16.0.0/12
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    // 192.168.0.0/16
    if (p0 === 192 && p1 === 168) return true
    // Link-local: 169.254.0.0/16
    if (p0 === 169 && p1 === 254) return true
    // Unspecified: 0.0.0.0/8
    if (p0 === 0) return true
    // Multicast: 224.0.0.0/4
    if (p0 >= 224 && p0 <= 239) return true
    // Reserved: 240.0.0.0/4
    if (p0 >= 240) return true
    return false
  } else if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase()
    // Loopback: ::1
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
    // Unspecified: ::
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true
    // Link-local: fe80::/10
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true
    // Unique local: fc00::/7
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    // Multicast: ff00::/8
    if (normalized.startsWith('ff')) return true
    // IPv4-mapped IPv6
    if (normalized.startsWith('::ffff:')) {
      const ipv4Part = ip.slice(7)
      if (net.isIPv4(ipv4Part)) {
        return isPrivateIp(ipv4Part)
      }
    }
    return false
  }
  return true
}

async function isSafeUrl (urlString: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlString)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    const hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }
    // Block standard local hostnames directly
    const lowerHostname = hostname.toLowerCase()
    if (lowerHostname === 'localhost' || lowerHostname === 'localhost.localdomain') {
      return false
    }
    // Check if direct IP
    if (net.isIP(hostname) !== 0) {
      return !isPrivateIp(hostname)
    }
    // Resolve hostname to check IPs
    const addresses = await dns.promises.lookup(hostname, { all: true })
    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        return false
      }
    }
    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (typeof req.body.imageUrl === 'string') {
      const url = req.body.imageUrl
      const isChallengeUrl = url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null
      if (isChallengeUrl) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const isSafe = isChallengeUrl || await isSafeUrl(url)
          if (!isSafe) {
            next(new Error('Blocked illegal URL: ' + url))
            return
          }
          const response = await fetch(url, { redirect: 'manual' })
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
