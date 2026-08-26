/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function parseSafeStringLiteral (str: string): string | null {
  if (str.length < 2) return null
  const firstChar = str[0]
  const lastChar = str[str.length - 1]
  if (firstChar !== lastChar) return null
  if (firstChar !== '"' && firstChar !== "'" && firstChar !== '`') return null

  let isEscaped = false
  for (let i = 1; i < str.length - 1; i++) {
    const char = str[i]
    if (isEscaped) {
      isEscaped = false
    } else if (char === '\\') {
      isEscaped = true
    } else if (char === firstChar) {
      return null
    }
  }
  if (isEscaped) return null

  const inner = str.substring(1, str.length - 1)
  return inner.replace(/\\(.)/g, (match, p1) => {
    if (p1 === 'n') return '\n'
    if (p1 === 'r') return '\r'
    if (p1 === 't') return '\t'
    if (p1 === 'b') return '\b'
    if (p1 === 'f') return '\f'
    return p1
  })
}

function safeEval (code: string): string {
  const parsedString = parseSafeStringLiteral(code)
  if (parsedString !== null) {
    return parsedString
  }

  if (/^-?\d+(\.\d+)?$/.test(code)) {
    return code
  }

  if (code === 'true' || code === 'false' || code === 'null' || code === 'undefined') {
    return code
  }

  throw new Error('Unsafe code execution blocked')
}

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        username = safeEval(code)
      } catch (err) {
        username = '\\\\' + username
      }
    } else {
      username = '\\\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
