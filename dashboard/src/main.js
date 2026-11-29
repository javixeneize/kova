import { createApp } from 'vue'
import './style.css'
import App from './App.vue'
import { applyTheme, savedTheme } from './theme'

applyTheme(savedTheme())
createApp(App).mount('#app')
