import './ui/styles.css'
import { mountKavachApp } from './ui/app'

const root = document.querySelector<HTMLElement>('#app')
if (root) {
  mountKavachApp(root)
}
