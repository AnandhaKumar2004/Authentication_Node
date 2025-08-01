const express = require('express')
const path = require('path')
const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const bcrypt = require('bcrypt')

const app = express()
app.use(express.json())

const dbPath = path.join(__dirname, 'userData.db')
let db = null

const initializeDbAndServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    })
    app.listen(3000, () => {
      console.log('Server Initiated Successfully')
    })
  } catch (e) {
    console.log(`DB Error: ${e.message}`)
    process.exit(1)
  }
}
initializeDbAndServer()

// API 1 - Register
app.post('/register', async (request, response) => {
  const {username, name, password, gender, location} = request.body

  if (password.length < 6) {
    return response.status(400).send('Password is too short')
  }

  const availabilityCheckQuery = `SELECT * FROM user WHERE username = ?`
  const userAvail = await db.get(availabilityCheckQuery, [username])

  if (!userAvail) {
    const encryptedPass = await bcrypt.hash(password, 10)
    const createNewUserQuery = `INSERT INTO user(username, password, name, gender, location) VALUES (?, ?, ?, ?, ?)`
    await db.run(createNewUserQuery, [
      username,
      encryptedPass,
      name,
      gender,
      location,
    ])
    return response.send('User created successfully')
  } else {
    return response.status(400).send('User already exists')
  }
})

// API 2 - Login
app.post('/login', async (request, response) => {
  const {username, password} = request.body

  const availabilityCheckQuery = `SELECT * FROM user WHERE username = ?`
  const userAvail = await db.get(availabilityCheckQuery, [username])

  if (!userAvail) {
    return response.status(400).send('Invalid user')
  }

  const checker = await bcrypt.compare(password, userAvail.password)
  if (checker) {
    return response.status(200).send('Login success!')
  } else {
    return response.status(400).send('Invalid password')
  }
})

// API 3 - Change Password
app.put('/change-password', async (request, response) => {
  const {username, oldPassword, newPassword} = request.body

  const availabilityCheckQuery = `SELECT * FROM user WHERE username = ?`
  const userAvail = await db.get(availabilityCheckQuery, [username])

  if (!userAvail) {
    return response.status(400).send('Invalid user')
  }

  const checker = await bcrypt.compare(oldPassword, userAvail.password)
  if (checker) {
    if (newPassword.length < 6) {
      return response.status(400).send('Password is too short')
    }

    const encryptedNewPassword = await bcrypt.hash(newPassword, 10)
    const changePassQuery = `UPDATE user SET password = ? WHERE username = ?`
    await db.run(changePassQuery, [encryptedNewPassword, username])

    return response.send('Password updated')
  } else {
    return response.status(400).send('Invalid current password')
  }
})

module.exports = app
